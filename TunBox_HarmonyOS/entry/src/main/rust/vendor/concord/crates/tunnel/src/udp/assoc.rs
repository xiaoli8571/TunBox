use concord_common::UdpAssoc;

use super::nat::handle_scoped;
use super::*;

/// An association is a scope over the one NAT: its flows carry `scope`, and its sessions'
/// records are cancelled with it, so each ends and cleans up as any session does.
struct TunnelAssoc {
    inner: Arc<Inner>,
    scope: CancellationToken,
}

impl UdpAssoc for TunnelAssoc {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        if !self.scope.is_cancelled() {
            handle_scoped(&self.inner, Some(&self.scope), flow, payload, reply);
        }
    }

    fn close(&self) {
        self.scope.cancel();
    }
}

impl Drop for TunnelAssoc {
    fn drop(&mut self) {
        self.scope.cancel();
    }
}

pub(crate) fn open_assoc(inner: &Arc<Inner>) -> Arc<dyn UdpAssoc> {
    Arc::new(TunnelAssoc {
        inner: inner.clone(),
        scope: CancellationToken::new(),
    })
}
