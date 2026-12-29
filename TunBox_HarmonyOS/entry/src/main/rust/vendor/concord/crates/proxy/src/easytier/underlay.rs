//! How a node's own traffic leaves the device, fixed by the node's `dialer-proxy` and never by
//! whoever dialed it first: a node without one stays off the joined network, and a node with one
//! sends everything through it.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::mesh::MeshClaims;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, HostResolver, Initiator, PacketSession, SockOpts,
};
use tokio::net::{TcpListener, UdpSocket};

use crate::node::Egress;

pub(super) struct Reach {
    egress: Egress,
    /// Without the mesh, so that nothing dialed with it is handed to the joined network.
    env: DialEnv,
    route: Route,
}

enum Route {
    Device { claims: Option<Arc<dyn MeshClaims>> },
    Via,
}

impl Reach {
    pub(super) fn new(
        egress: Egress,
        env: &DialEnv,
        outside_mesh: Option<&Arc<dyn HostResolver>>,
    ) -> Reach {
        let mut own = env.clone();
        let claims = own.mesh.take();
        let route = if egress.is_via() {
            Route::Via
        } else {
            if let Some(resolver) = outside_mesh {
                own.resolver = resolver.clone();
            }
            Route::Device { claims }
        };
        Reach {
            egress,
            env: own,
            route,
        }
    }

    pub(super) fn name(&self) -> &Arc<str> {
        self.egress.name()
    }

    pub(super) fn resolver(&self) -> &Arc<dyn HostResolver> {
        &self.env.resolver
    }

    fn admits(&self, peer: SocketAddr) -> io::Result<()> {
        let Route::Device { claims } = &self.route else {
            return Ok(());
        };
        match concord_common::mesh::policy_for(claims.as_deref(), &Address::Socket(peer)) {
            None => Ok(()),
            Some(policy) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{peer} belongs to {policy}; an easytier node reaches it with `dialer-proxy: {policy}`"
                ),
            )),
        }
    }

    pub(super) async fn connect(&self, peer: SocketAddr) -> io::Result<BoxStream> {
        let cx = DialCx::new(&self.env, Initiator::Proxy, None);
        if self.via() {
            return self.egress.dial(&cx, &Address::Socket(peer)).await;
        }
        self.egress
            .dial_device(&cx, peer, |endpoint| self.admits(endpoint))
            .await
    }

    /// The session that carries datagrams to `peer`, for a node with a `dialer-proxy`.
    pub(super) async fn carrier(&self, peer: SocketAddr) -> io::Result<Arc<dyn PacketSession>> {
        let cx = DialCx::new(&self.env, Initiator::Proxy, None);
        self.egress
            .carrier(&cx, peer)
            .await?
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn via(&self) -> bool {
        matches!(self.route, Route::Via)
    }

    /// The options of a socket the node binds. Behind a `dialer-proxy` such a socket only holds
    /// a port, and the node's own options belong to what the proxy dials.
    fn bind_opts(&self) -> SockOpts {
        match self.route {
            Route::Device { .. } => SockOpts {
                tunnel_udp_buffers: true,
                ..self.egress.sock_opts(&self.env)
            },
            Route::Via => SockOpts::default(),
        }
    }

    pub(super) fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket> {
        self.env.sockets.bind_udp_at(local, &self.bind_opts())
    }

    pub(super) fn listen(&self, local: SocketAddr, shared: bool) -> io::Result<TcpListener> {
        self.env
            .sockets
            .listen_tcp(local, shared, &self.bind_opts())
    }

    pub(super) fn send_allowed(&self, peer: SocketAddr) -> bool {
        self.admits(peer).is_ok()
    }

    /// The local address a packet to `dest` would leave from, found without sending one.
    pub(super) fn local_addr_for(&self, dest: SocketAddr) -> io::Result<SocketAddr> {
        if self.via() {
            return Ok(super::unspecified(dest.is_ipv6()));
        }
        self.admits(dest)?;
        let socket = self
            .env
            .sockets
            .bind_udp(dest.ip(), &self.egress.sock_opts(&self.env))?
            .into_std()?;
        socket.connect(dest)?;
        socket.local_addr()
    }
}
