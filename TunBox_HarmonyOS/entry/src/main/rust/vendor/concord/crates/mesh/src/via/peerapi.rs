//! The connections peers open to the node's `PeerAPI` on its stack.

use std::sync::Arc;

use concord_common::sync::lock;
use concord_proxy::stack::NetStream;
use concord_tsnet::{Conns, PEERAPI_PORT};

use super::{Pipe, STREAM_SLOTS, Via, pump_stream};
use crate::attempt::NodeSlot;
use crate::launch::NodeOps;
use crate::tunnel::Tunnel;

impl Via {
    /// Makes later connections to the tailnet on `tunnel`, and hands `node` the ones peers open
    /// to its `PeerAPI` there.
    pub(crate) fn carry_on(self: &Arc<Self>, tunnel: &Arc<Tunnel>, node: &Arc<NodeSlot>) {
        *lock(&self.tunnel) = Arc::downgrade(tunnel);
        let mut peers = tunnel.stack.listen_tcp(PEERAPI_PORT);
        let (via, node) = (self.clone(), node.clone());
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            while let Some(Some(peer)) = stop.run_until_cancelled(peers.recv()).await {
                via.serve(&node, peer);
            }
        });
    }

    fn serve(&self, node: &NodeSlot, peer: NetStream) {
        let (remote, local) = (peer.peer_addr(), peer.local_addr());
        let pipe = Arc::new(Pipe::new(false, STREAM_SLOTS, self.stop.child_token()));
        pipe.opened();
        let pumping = |pipe: Arc<Pipe>| async move { pump_stream(&pipe, Box::new(peer)).await };
        if let Some(conn) = self.register(pipe, pumping)
            && !matches!(
                node.with(|node| node.serve_peerapi(conn, remote, local)),
                Ok(true)
            )
        {
            self.close(conn);
        }
    }
}
