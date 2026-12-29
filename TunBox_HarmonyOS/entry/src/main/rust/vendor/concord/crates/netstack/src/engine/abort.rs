use std::io;
use std::net::SocketAddr;

use super::TcpStack;
use crate::tcp::Egress;

impl TcpStack {
    /// Resets the connection between `local` and `remote`, if the stack holds one; its stream
    /// fails with `ConnectionAborted`.
    pub fn abort(&mut self, local: SocketAddr, remote: SocketAddr, egress: &mut dyn Egress) {
        let Some(&index) = self.by_addr.get(&(local, remote)) else {
            return;
        };
        let id = self.id_of(index);
        let Some(mut conn) = self.take(id) else {
            return;
        };
        conn.tcb.abort(
            &mut conn.shared.lock(),
            &mut self.wakes,
            io::ErrorKind::ConnectionAborted,
        );
        self.settle(id, conn, egress);
    }
}
