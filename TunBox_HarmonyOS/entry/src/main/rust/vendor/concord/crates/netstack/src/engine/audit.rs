use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use super::TcpStack;
use crate::buffer::{ChunkPool, MAX_RANGES};
use crate::stream::{ConnId, Notifier, Shared};

impl TcpStack {
    /// Panics unless every connection keeps the bounds its buffers promise, and adds each
    /// connection's shared state to `owned` so the caller can see it freed once the
    /// connection is gone.
    pub(crate) fn audit(&self, owned: &mut Vec<Weak<Shared>>) {
        let mut live = 0;
        let now = self.now();
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(conn) = slot.conn.as_deref() else {
                continue;
            };
            live += 1;
            let key = (conn.tcb.local, conn.tcb.remote);
            assert_eq!(
                self.by_addr.get(&key).copied(),
                Some(index as u32),
                "a live connection is not the one its addresses find"
            );
            assert!(
                !conn.tcb.lingers_in_time_wait(now),
                "a connection in TIME_WAIT has no deadline to end it"
            );
            let state = conn.shared.lock();
            let (ranges, held) = conn.tcb.out_of_order();
            assert!(ranges <= MAX_RANGES, "{ranges} out-of-order ranges held");
            let past = conn.tcb.held_past_offer(&state);
            assert_eq!(
                past, 0,
                "received data reaches {past} bytes past the published edge"
            );
            let cap = conn.tcb.rcv_cap_max() as usize;
            assert!(
                state.recv.len() + held <= cap,
                "{} unread and {held} out-of-order bytes exceed the receive cap {cap}",
                state.recv.len()
            );
            assert!(
                state.send.len() <= self.config.tcp.send_buffer_max,
                "{} bytes queued to send exceed the send buffer",
                state.send.len()
            );
            assert!(state.transmitted <= state.send.len());
            let shared = Arc::as_ptr(&conn.shared);
            if !owned
                .iter()
                .any(|seen| seen.strong_count() > 0 && std::ptr::eq(seen.as_ptr(), shared))
            {
                owned.push(Arc::downgrade(&conn.shared));
            }
        }
        assert_eq!(live, self.live, "the live count drifted");
        assert_eq!(
            self.by_addr.len(),
            live,
            "an address maps to no live connection"
        );
        assert!(live <= self.config.max_connections);
    }

    pub(crate) fn conn_at(&self, local: SocketAddr, remote: SocketAddr) -> Option<ConnId> {
        let index = *self.by_addr.get(&(local, remote))?;
        Some(self.id_of(index))
    }

    pub(crate) fn owned_parts(&self) -> (Weak<ChunkPool>, Weak<Notifier>) {
        (Arc::downgrade(&self.pool), Arc::downgrade(&self.notifier))
    }
}
