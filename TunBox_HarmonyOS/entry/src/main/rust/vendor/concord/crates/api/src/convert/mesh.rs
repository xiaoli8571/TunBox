use concord_common::mesh;
use concord_proto::types::{
    MeshLogin, MeshNetwork, MeshPath, MeshPeer, MeshPingResult, MeshState, MeshStatus,
};

fn peer(peer: mesh::MeshPeer) -> MeshPeer {
    MeshPeer {
        id: peer.id,
        name: peer.name,
        dns_name: peer.dns_name,
        addrs: peer.addrs.iter().map(ToString::to_string).collect(),
        os: peer.os,
        online: peer.online,
        exit_option: peer.exit_option,
        last_seen: peer.last_seen,
        key_expiry: peer.key_expiry,
        routes: peer.routes,
        rx: peer.rx,
        tx: peer.tx,
    }
}

pub fn mesh_status(network: MeshNetwork, status: mesh::MeshStatus) -> MeshStatus {
    MeshStatus {
        network,
        state: match status.state {
            mesh::MeshState::Starting => MeshState::Starting,
            mesh::MeshState::NeedsLogin => MeshState::NeedsLogin,
            mesh::MeshState::NeedsApproval => MeshState::NeedsApproval,
            mesh::MeshState::Running => MeshState::Running,
            mesh::MeshState::Stopped => MeshState::Stopped,
            mesh::MeshState::Failed => MeshState::Failed,
        },
        login: match status.login {
            mesh::MeshLogin::Idle => MeshLogin::Idle,
            mesh::MeshLogin::Fetching => MeshLogin::Fetching,
            mesh::MeshLogin::Ready(url) => MeshLogin::Ready { url },
            mesh::MeshLogin::Failed(error) => MeshLogin::Failed { error },
        },
        error: status.error,
        name: status.network,
        own: status.own.map(peer),
        exit_node: status.exit_node,
        peers: status.peers.into_iter().map(peer).collect(),
    }
}

pub fn mesh_ping(ping: mesh::MeshPing) -> MeshPingResult {
    let (path, via) = match ping.path {
        mesh::MeshPath::Direct(endpoint) => (MeshPath::Direct, endpoint),
        mesh::MeshPath::Relay(region) => (MeshPath::Relay, region),
        mesh::MeshPath::Peer(name) => (MeshPath::Peer, name),
    };
    MeshPingResult {
        latency_us: u64::try_from(ping.latency.as_micros()).unwrap_or(u64::MAX),
        path,
        via,
    }
}
