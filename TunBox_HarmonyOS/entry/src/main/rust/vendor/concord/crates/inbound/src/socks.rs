use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::quota::OwnedQuotaGuard;
use concord_common::{BoxStream, InboundKind, PeekedStream};
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use crate::ctx::{Client, HANDSHAKE_TIMEOUT, ListenCtx, Live, Peer, Slot};
use crate::socks_udp::DedicatedRelay;
use crate::socks4;
use crate::socks5::{self, Answering, Command};
use crate::spec::Asks;

pub(crate) async fn handle_socks4(
    ctx: &ListenCtx,
    mut stream: TcpStream,
    peer: Peer,
    creds: impl Asks,
) {
    let Ok(Ok(request)) = timeout(
        HANDSHAKE_TIMEOUT,
        socks4::server_handshake(&mut stream, creds),
    )
    .await
    else {
        return;
    };
    let client = Client {
        user: request.user,
        host: false,
    };
    let meta = ctx.tcp_meta(InboundKind::Socks4, &peer, request.target, client);
    ctx.hand_off(meta, Box::new(stream));
}

/// `live` is what `port` served when the client was accepted: a CONNECT goes where it sends
/// it, while an association is opened only if the port still admits.
pub(crate) async fn handle_socks5(
    (port, live): (&Arc<Slot>, &Live),
    stream: TcpStream,
    peer: Peer,
    bind_local: SocketAddr,
    creds: impl Asks,
    permit: OwnedQuotaGuard,
) {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    // The greeting and request arrive in one or two segments; reading them through a buffer takes one `recv`
    // per segment instead of one per field, as mihomo's bufio reader does.
    let mut buffered = BufReader::with_capacity(512, stream);
    let Ok(Ok(request)) =
        timeout_at(deadline, socks5::server_handshake(&mut buffered, creds)).await
    else {
        return;
    };
    let ahead = buffered.buffer().to_vec();
    let mut stream = buffered.into_inner();
    match request.command {
        Command::Connect(target) => {
            drop(permit);
            let meta = live.tcp.tcp_meta(
                InboundKind::Socks5,
                &peer,
                target,
                request.auth.into_client(),
            );
            let (stream, refusal) = Answering::new(stream, peer.local);
            let stream: BoxStream = if ahead.is_empty() {
                Box::new(stream)
            } else {
                Box::new(PeekedStream::new(ahead, stream))
            };
            live.tcp.hand_off_answering(meta, stream, Box::new(refusal));
        }
        Command::UdpAssociate(declared) => {
            let relay = match DedicatedRelay::open(port, &peer, bind_local, &declared, request.auth)
            {
                Ok(relay) => relay,
                Err(err) => {
                    let _ =
                        timeout_at(deadline, socks5::reply_error(&mut stream, err.reply_code()))
                            .await;
                    return;
                }
            };
            if !matches!(
                timeout_at(
                    deadline,
                    socks5::reply_success(&mut stream, relay.relay_local)
                )
                .await,
                Ok(Ok(()))
            ) {
                return;
            }
            drop(permit);
            relay.run(stream).await;
        }
    }
}
