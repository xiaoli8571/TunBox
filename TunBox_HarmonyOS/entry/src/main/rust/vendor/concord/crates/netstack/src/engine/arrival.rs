use std::net::{IpAddr, SocketAddr};

use crate::attach::Gather;
use crate::tcp::{Egress, Reset, Tcb};
use crate::wire::{
    DropReason, FLAG_ACK, FLAG_RST, TcpHeader, TcpOptions, TcpSegment, emit_tcp, tcp_checksum_ok,
};

use super::{Admit, TcpInput, TcpStack};

/// A parsed segment and its local connection lookup. The stack borrow prevents slot reuse
/// before the caller delivers the segment or hands it to another queue.
pub struct TcpArrival<'s, 'a> {
    pub(super) stack: &'s mut TcpStack,
    pub(super) seg: TcpSegment<'a>,
    pub(super) local: SocketAddr,
    pub(super) remote: SocketAddr,
    pub(super) index: Option<u32>,
}

impl<'a> TcpArrival<'_, 'a> {
    /// A host routes only local table misses. This keeps a replacement SYN for a local
    /// TIME_WAIT connection on the stack that owns it.
    pub fn unbound(&self) -> Option<(SocketAddr, SocketAddr, bool)> {
        self.index
            .is_none()
            .then_some((self.local, self.remote, self.seg.is_syn()))
    }

    pub fn deliver(
        self,
        egress: &mut dyn Egress,
        admit: impl FnOnce(SocketAddr, SocketAddr) -> Admit,
        gather: &mut Gather<'a>,
    ) -> TcpInput {
        let Self {
            stack,
            seg,
            local,
            remote,
            mut index,
        } = self;
        if stack.flush_inline_with_gather(gather, egress) {
            index = stack.by_addr.get(&(local, remote)).copied();
        }
        let now = stack.batch_now.unwrap_or_else(|| stack.now());
        if let Some(index) = index {
            let id = stack.id_of(index);
            let Some(mut conn) = stack.take(id) else {
                return TcpInput::Handled;
            };
            if !gather.owned_by(&conn.shared) {
                stack.flush(gather);
                gather.bind(&conn.shared);
            }
            if !(seg.is_syn() && conn.tcb.accepts_new_syn(&seg)) {
                stack.segment(&mut conn, &seg, now, gather);
                stack.settle(id, conn, egress);
                return TcpInput::Handled;
            }
            // A new incarnation takes the address pair at once; what the old one still owes
            // its socket goes out from its slot.
            stack.flush(gather);
            stack.by_addr.remove(&(local, remote));
            conn._owner = None;
            conn.tcb
                .close(&mut conn.shared.lock(), &mut stack.wakes, None);
            stack.settle(id, conn, egress);
        }
        if seg.has(FLAG_RST) {
            return TcpInput::Handled;
        }
        if !seg.is_syn() {
            stack.send_reset(egress, local, remote, Reset::reply(&seg));
            return TcpInput::Reset;
        }
        if stack.live >= stack.config.max_connections && !stack.evict_flow() {
            return TcpInput::Refused;
        }
        match admit(remote, local) {
            Admit::Accept(tag) => {
                let iss = stack.iss(local, remote, now);
                let tcb = Tcb::passive(local, remote, &seg, stack.config.tcp, iss, now);
                if stack.insert(tcb, tag, true).is_some() {
                    TcpInput::Opened
                } else {
                    TcpInput::Refused
                }
            }
            Admit::Reject => {
                stack.send_reset(egress, local, remote, Reset::reply(&seg));
                TcpInput::Reset
            }
            Admit::Drop => TcpInput::Handled,
        }
    }
}

impl TcpStack {
    /// Parses an arriving segment and looks up its local connection. The caller can route
    /// an unbound segment before it obtains any transmit resources for this stack.
    pub fn arrival<'s, 'a>(
        &'s mut self,
        src: IpAddr,
        dst: IpAddr,
        l4: &'a [u8],
    ) -> Result<TcpArrival<'s, 'a>, DropReason> {
        if !self.checksum_admits(src, dst, l4) {
            return Err(DropReason::Checksum);
        }
        let (local, remote, seg, index) = self.lookup_tcp(src, dst, l4)?;
        Ok(TcpArrival {
            stack: self,
            seg,
            local,
            remote,
            index,
        })
    }

    pub(super) fn checksum_admits(&self, src: IpAddr, dst: IpAddr, l4: &[u8]) -> bool {
        !self.config.verify_tcp_checksum || tcp_checksum_ok(src, dst, l4)
    }

    /// A reply draws on the budget `poll` refills each pass; a connection's ABORT does not.
    pub(super) fn send_reset(
        &mut self,
        egress: &mut dyn Egress,
        local: SocketAddr,
        remote: SocketAddr,
        reset: Reset,
    ) {
        if matches!(reset, Reset::Reply { .. }) {
            if self.resets_left == 0 {
                return;
            }
            self.resets_left -= 1;
        }
        send_rst(egress, local, remote, reset);
    }
}

fn send_rst(egress: &mut dyn Egress, local: SocketAddr, remote: SocketAddr, reset: Reset) {
    let (seq, ack) = match reset {
        Reset::Abort { seq, ack } => (seq, Some(ack)),
        Reset::Reply { seq, ack } => (seq, ack),
    };
    let header = TcpHeader {
        src: local,
        dst: remote,
        seq: seq.0,
        ack: ack.map_or(0, |a| a.0),
        flags: FLAG_RST | if ack.is_some() { FLAG_ACK } else { 0 },
        window: 0,
    };
    let checksum = egress.checksum();
    egress.send(&mut |buf| {
        emit_tcp(buf, &header, &TcpOptions::default(), 0, checksum, |_| {
            Some(())
        })
    });
}
