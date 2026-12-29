//! mihomo's mieru listener (`listener/inbound/mieru.go`, `listener/mieru/server.go`)
//! speaking the `enfein/mieru/v3` v3 TCP stream and UDP packet underlay protocols.

mod auth;
mod packet;
mod stream;
mod udp_session;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::{InboundCx, OnUdp, Peer, Protocol, UdpEndpointService};
use concord_common::{Address, FlowMeta, InboundInfo, InboundKind, Network};
use concord_config::listener::{MieruServer, MieruTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) use self::auth::Replays;
use self::auth::Users;
use self::packet::MieruUdp;
use self::stream::MieruTcp;
use super::{ServerError, packets};
use crate::addr_codec::SOCKS;
use crate::dgram::StreamSession;
use crate::mieru::pattern::Pattern;
use crate::mieru::stream::MieruStream;
use crate::mieru::{CONNECT, UDP_ASSOCIATE, udp};

/// `enfein/mieru/v3` `apis/server/server.go:141`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS5_SUCCESS: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

struct Shared {
    users: Arc<Users>,
    user_hint_is_mandatory: bool,
    pattern: Arc<Pattern>,
    tcp_idle_timeout: Option<Duration>,
    replays: Arc<Replays>,
}

pub(super) fn build(server: &MieruServer, kept: &Arc<Replays>) -> Result<Protocol, ServerError> {
    server
        .check()
        .map_err(|reason| ServerError::Invalid(format!("mieru: {reason}")))?;
    let pattern = Pattern::parse(&server.traffic_pattern).map_err(|err| {
        ServerError::Invalid(format!(
            "mieru: failed to decode traffic pattern {:?}: {err}",
            server.traffic_pattern
        ))
    })?;
    let shared = Arc::new(Shared {
        users: Arc::new(Users::new(&server.users)),
        user_hint_is_mandatory: server.user_hint_is_mandatory,
        pattern: Arc::new(pattern),
        tcp_idle_timeout: (server.tcp_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(server.tcp_idle_timeout_secs)),
        replays: kept.clone(),
    });
    match server.transport {
        MieruTransport::Tcp => Ok(Protocol {
            kind: InboundKind::Mieru,
            stream: Some(Arc::new(MieruTcp::new(shared))),
            udp: None,
        }),
        MieruTransport::Udp => Ok(Protocol {
            kind: InboundKind::Mieru,
            stream: None,
            udp: Some(OnUdp::Endpoint(UdpEndpointService::new(MieruUdp::new(
                shared,
            )))),
        }),
    }
}

struct Association {
    stream: MieruStream,
    dst: Address,
    inbound: InboundInfo,
}

/// Reads the session's SOCKS5 request, replies with a fixed success as mihomo's listener
/// does (`listener/mieru/server.go:19-86`; mieru leaves the reply to its application), and
/// hands a `CONNECT` flow to the tunnel. A UDP association is the underlay's to serve.
async fn accept_session(
    mut stream: MieruStream,
    user: Arc<str>,
    peer: Peer,
    cx: &InboundCx,
) -> Option<Association> {
    let request = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        if head[0] != 5 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid socks5 version",
            ));
        }
        let dst = SOCKS.read(&mut stream).await?;
        Ok((head[1], dst))
    })
    .await;
    let Ok(Ok((command, dst))) = request else {
        return None;
    };
    if stream.write_all(&SOCKS5_SUCCESS).await.is_err() || stream.flush().await.is_err() {
        return None;
    }
    let inbound = cx.inbound(InboundKind::Mieru, peer.local, Some(user));
    match command {
        CONNECT => cx.handler.handle_tcp(
            FlowMeta {
                network: Network::Tcp,
                inbound,
                src: peer.src,
                dst,
                dscp: 0,
            },
            Box::new(stream),
        ),
        UDP_ASSOCIATE => {
            return Some(Association {
                stream,
                dst,
                inbound,
            });
        }
        _ => {}
    }
    None
}

/// Over the TCP underlay the association's datagrams are read straight off the stream.
async fn serve_over_tcp(stream: MieruStream, user: Arc<str>, peer: Peer, cx: Arc<InboundCx>) {
    let Some(association) = accept_session(stream, user, peer, &cx).await else {
        return;
    };
    packets::serve(
        Box::new(association.stream),
        udp::Frames,
        udp::Frames,
        association.dst,
        association.inbound,
        peer.src,
        cx,
    )
    .await;
}

async fn serve_over_udp(stream: MieruStream, user: Arc<str>, peer: Peer, cx: Arc<InboundCx>) {
    let Some(association) = accept_session(stream, user, peer, &cx).await else {
        return;
    };
    let session = Arc::new(StreamSession::new(
        Box::new(association.stream),
        udp::Frames,
        udp::Frames,
        association.dst,
        &cx.tasks,
    ));
    packets::serve_session(session, association.inbound, peer.src, cx).await;
}
