use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The kind of network a `mesh.*` call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MeshNetwork {
    Tailscale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MeshState {
    /// Coming up. A node state the core does not know is reported as this too.
    Starting,
    /// The user has to log in; `login` says where that stands.
    NeedsLogin,
    /// Logged in, and waiting for the network's admin to let the device in.
    NeedsApproval,
    Running,
    Stopped,
    /// The network could not be started; `error` says why.
    Failed,
}

/// Where an interactive login stands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum MeshLogin {
    /// None is under way.
    #[default]
    Idle,
    /// A link has been asked for and has not arrived.
    Fetching,
    /// The link the user has to open.
    Ready { url: String },
    /// Why there is no link. `mesh.login` asks again; nothing else does.
    Failed { error: String },
}

/// How a ping reached its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MeshPath {
    Direct,
    Relay,
    Peer,
}

dto! {
    pub struct MeshParams {
        pub network: MeshNetwork,
    }

    pub struct MeshWatchParams {
        pub network: MeshNetwork,
        #[serde(flatten)]
        pub watch: super::WatchOptions,
    }

    pub struct MeshPeer {
        pub id: String,
        pub name: String,
        pub dns_name: String,
        pub addrs: Vec<String>,
        pub os: String,
        pub online: bool,
        /// The peer offers itself as an exit node.
        pub exit_option: bool,
        /// Unix milliseconds; zero when unknown.
        pub last_seen: i64,
        /// Unix milliseconds; zero when the key does not expire or no expiry is given.
        pub key_expiry: i64,
        /// The peer's subnet routes while the node accepts routes, without default routes and
        /// the peer's own addresses. A route that overlaps the device's own network is listed
        /// but not taken.
        pub routes: Vec<String>,
        /// The node's byte counts for this peer as of the last sample; a status read asks for
        /// the next one. Zero before a sample arrives and after one fails. They change without
        /// a `mesh.watch` delivery.
        pub rx: u64,
        pub tx: u64,
    }

    pub struct MeshStatus {
        pub network: MeshNetwork,
        pub state: MeshState,
        pub login: MeshLogin,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub error: String,
        /// The network's own name, a tailnet's for tailscale.
        pub name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub own: Option<MeshPeer>,
        /// The `id` of the exit node in use, empty for none.
        pub exit_node: String,
        pub peers: Vec<MeshPeer>,
    }

    /// Acts on the node running when the call is served. Success means that node took the
    /// choice, even if another replaced it before the reply; the replacement is not changed.
    pub struct MeshExitNodeParams {
        pub network: MeshNetwork,
        /// A peer's address or name, `auto:any`, or empty for none.
        pub exit_node: String,
    }

    pub struct MeshPingParams {
        pub network: MeshNetwork,
        /// A peer's address in the network.
        pub addr: String,
        /// Positive timeout in milliseconds; capped at the core's control timeout.
        pub timeout_ms: u32,
    }

    pub struct MeshPingResult {
        pub latency_us: u64,
        pub path: MeshPath,
        /// The peer's endpoint for `direct`, the relay's region for `relay`, the peer relay's
        /// endpoint (`ip:port:vni:<id>`) for `peer`.
        pub via: String,
    }
}
