use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, ConnStep, DialCx, Initiator, Network, Outbound, OutboundInfo, OutboundKind,
    PacketSession, SockOpts, Tasks,
};
use concord_net::{DirectPacketSession, LoopbackGuard, dial_tcp};

use crate::node::Egress;

pub(crate) struct Direct {
    info: OutboundInfo,
    egress: Option<Egress>,
    loopback: Option<Arc<LoopbackGuard>>,
    tasks: Tasks,
}

impl Direct {
    pub(crate) fn new(
        info: OutboundInfo,
        egress: Option<Egress>,
        loopback: Option<Arc<LoopbackGuard>>,
        tasks: Tasks,
    ) -> Self {
        Direct {
            info,
            egress,
            loopback,
            tasks,
        }
    }

    fn opts(&self, cx: &DialCx<'_>) -> SockOpts {
        match &self.egress {
            Some(egress) => egress.sock_opts(cx.env),
            None => cx.env.sock_opts.clone(),
        }
    }
}

#[async_trait]
impl Outbound for Direct {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        if let Some(policy) = cx.env.mesh_policy(dst) {
            let mut inner = cx.enter(&self.info.name)?;
            (inner.reached, inner.carrier) = (cx.reached, cx.carrier);
            return cx.env.nodes.dial_via(policy, &inner, dst).await;
        }
        if let (Some(guard), Some((src, arrived_at))) = (&self.loopback, cx.inbound) {
            guard.check_flow(src, arrived_at)?;
        }
        let direct = DialCx::new(cx.env, Initiator::Direct, cx.deadline)
            .with_trace(cx.trace())
            .with_found(cx.found());
        let stream = dial_tcp(&direct, dst, self.info.ip_version, &self.opts(cx)).await?;
        if let Ok(peer) = stream.peer_addr() {
            cx.reach(peer.ip());
        }
        cx.mark(ConnStep::Connected);
        Ok(match &self.loopback {
            Some(guard) => Box::new(guard.track_tcp(stream)),
            None => Box::new(stream),
        })
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let direct = DialCx::new(cx.env, Initiator::Direct, cx.deadline).with_trace(cx.trace());
        let session = DirectPacketSession::associate(
            &direct,
            hint,
            self.info.ip_version,
            &self.opts(cx),
            self.loopback.as_ref(),
            &self.tasks,
        )
        .await?;
        Ok(Arc::new(session))
    }

    fn dials_here(&self, _network: Network) -> bool {
        true
    }
}

/// A `direct` node of the profile, which dials the addresses its `ip-version` names.
pub(crate) fn info_of(egress: &Egress) -> OutboundInfo {
    OutboundInfo {
        ip_version: egress.version(),
        ..info(egress.name().clone(), OutboundKind::Direct)
    }
}

pub(crate) fn info(name: impl Into<Arc<str>>, kind: OutboundKind) -> OutboundInfo {
    OutboundInfo {
        name: name.into(),
        kind,
        addr: Arc::from(""),
        udp: true,
        provider: None,
        ip_version: concord_common::IpVersion::Dual,
    }
}
