//! The ports a node's own addresses admit into the device's loopback. The committed table is
//! slot state, and only the stack of a `Ready` tunnel carries entries made from it.

use std::sync::{Arc, Weak};

use concord_common::FlowHandler;
use concord_common::mesh::InboundPorts;
use concord_proxy::stack::Retired;

use super::{SlotPhase, SlotState, TailnetSlot, TunnelState};
use crate::tunnel::Tunnel;

#[cfg(test)]
#[path = "slot_inbound_tests.rs"]
mod tests;

const _: () = assert!(concord_tsnet::PEERAPI_PORT == concord_common::mesh::PEERAPI_PORT);

/// A port table and the handler that takes what it admits.
#[derive(Clone)]
pub struct Inbound {
    pub ports: InboundPorts,
    pub handler: Arc<dyn FlowHandler>,
}

#[derive(Default)]
pub(super) struct Admission {
    committed: Option<Committed>,
}

struct Committed {
    ports: InboundPorts,
    /// Weak: the handler's runtime holds this slot through its outbound.
    handler: Weak<dyn FlowHandler>,
}

impl Admission {
    /// Puts the committed ports on the tunnel's stack, or with `open` unset takes them off it.
    fn admit(&self, tunnel: &Tunnel, open: bool) -> Retired {
        let Some(committed) = &self.committed else {
            return Retired::default();
        };
        let Some(handler) = committed.handler.upgrade() else {
            return Retired::default();
        };
        let none = InboundPorts::default();
        let ports = if open { &committed.ports } else { &none };
        tunnel.stack.admit_inbound(ports, &handler)
    }
}

impl SlotState {
    fn ready(&self) -> Option<&Arc<Tunnel>> {
        match &self.phase {
            SlotPhase::Active {
                tunnel: TunnelState::Ready(tunnel),
                ..
            } => Some(tunnel),
            _ => None,
        }
    }

    pub(super) fn detach_ready(&self) -> Retired {
        match self.ready() {
            Some(tunnel) => self.inbound.admit(tunnel, false),
            None => Retired::default(),
        }
    }

    /// Settles admission after the tunnel state moved away from `before`.
    pub(super) fn tunnel_moved(&self, before: Option<Arc<Tunnel>>) -> Retired {
        let now = self.ready();
        let mut retired = Retired::default();
        if let Some(old) = before
            && now.is_none_or(|now| !Arc::ptr_eq(now, &old))
        {
            retired.merge(self.inbound.admit(&old, false));
        }
        if let Some(now) = now {
            retired.merge(self.inbound.admit(now, true));
        }
        retired
    }

    fn commit_inbound(&mut self, next: Option<Inbound>) -> Retired {
        let mut retired = match next {
            Some(_) => Retired::default(),
            None => self.detach_ready(),
        };
        self.inbound.committed = next.map(|next| Committed {
            ports: next.ports,
            handler: Arc::downgrade(&next.handler),
        });
        retired.merge(self.tunnel_moved(None));
        retired
    }
}

impl TailnetSlot {
    /// Makes `next` the slot's port table, for the stack it has now and any it gets. Callers
    /// hold the mesh's commit right, which orders tables against each other and a logout.
    pub(crate) fn set_inbound(&self, next: Option<Inbound>) {
        let revoked = self.lock_state().commit_inbound(next);
        drop(revoked);
    }
}
