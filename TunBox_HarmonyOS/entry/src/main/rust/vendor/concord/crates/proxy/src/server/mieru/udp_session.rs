use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};

use concord_common::Tasks;
use tokio_util::sync::CancellationToken;

use super::packet::{PortSocket, SessionTable, send_datagram};
use crate::mieru::meta::{self, Kinds};
use crate::mieru::packet::Datagrams;
use crate::mieru::session::{OutAction, SessionRole};
use crate::mieru::underlay::Out;
use crate::util::lock;

pub(super) struct ServerUdpRole {
    pub(super) socket: Weak<PortSocket>,
    pub(super) bound_v6: bool,
    pub(super) peer: SocketAddr,
    pub(super) datagrams: Arc<Datagrams>,
    pub(super) table: Arc<Mutex<SessionTable>>,
    pub(super) die: CancellationToken,
    pub(super) client_low_entropy: bool,
    pub(super) tasks: Tasks,
}

impl SessionRole for ServerUdpRole {
    const KINDS: &'static Kinds = &meta::SERVER;
    const DEFER_DATA: bool = false;
    const REPLY_OPEN_ON_IN: bool = true;

    fn die(&self) -> &CancellationToken {
        &self.die
    }

    fn datagrams(&self) -> &Datagrams {
        &self.datagrams
    }

    fn takes_low_entropy(&self) -> bool {
        self.client_low_entropy
    }

    fn classify_out(&self, out: Out) -> Option<OutAction> {
        match out {
            Out::Data { data, .. } => Some(OutAction::Data(data)),
            Out::First { .. } | Out::OpenResp { .. } | Out::Close { .. } | Out::CloseAck { .. } => {
                None
            }
        }
    }

    async fn transmit(&self, datagram: &[u8]) -> io::Result<()> {
        let Some(socket) = self.socket.upgrade() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        send_datagram(&socket, self.bound_v6, datagram, self.peer).await
    }

    fn reply_detached(&self, datagram: Vec<u8>) {
        let socket = self.socket.clone();
        let bound_v6 = self.bound_v6;
        let peer = self.peer;
        self.tasks.spawn_detached(async move {
            if let Some(socket) = socket.upgrade() {
                let _ = send_datagram(&socket, bound_v6, &datagram, peer).await;
            }
        });
    }

    fn on_data_in(&mut self, kind: u8) {
        if kind == meta::DATA_C2S_LOW {
            self.client_low_entropy = true;
        }
    }

    fn on_remove(&self, id: u32) {
        lock(&self.table).remove(self.peer, id);
    }
}
