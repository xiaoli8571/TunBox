use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::{FlowKey, Network, Tasks};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};

use crate::dns;
use crate::stack::{DnsConfig, FlowSink};

const BACKLOG: i32 = i32::MAX;
const FIRST_ACCEPT_BACKOFF: Duration = Duration::from_millis(5);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);

/// Both families on one port: the redirect rule of an `inet` table carries a single port.
pub(crate) fn bind() -> io::Result<TcpListener> {
    let socket = match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
        Ok(socket) => {
            socket.set_only_v6(false)?;
            socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
            socket
        }
        Err(err) if err.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
            socket
        }
        Err(err) => return Err(err),
    };
    socket.listen(BACKLOG)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

pub(crate) struct Handoff {
    pub sink: Arc<dyn FlowSink>,
    pub dns: Option<Arc<DnsConfig>>,
    pub tasks: Tasks,
}

impl Handoff {
    fn take(&self, stream: TcpStream, peer: SocketAddr) {
        let Some(flow) = flow_of(&stream, peer) else {
            return;
        };
        if let Some(dns) = &self.dns
            && dns.matcher.matches(flow.dst)
        {
            let handler = Arc::clone(&dns.handler);
            drop(self.tasks.spawn(dns::serve_tcp(stream, handler)));
            return;
        }
        let _ = stream.set_nodelay(true);
        self.sink.redirected(flow, Box::new(stream));
    }
}

fn flow_of(stream: &TcpStream, peer: SocketAddr) -> Option<FlowKey> {
    let local = stream.local_addr().ok()?;
    let original = concord_platform::original_dst(stream).ok()?;
    let plain = |addr: SocketAddr| SocketAddr::new(unmap(addr.ip()), addr.port());
    let dst = plain(original);
    // A connection made to the listener itself would be dialled back into it.
    if dst == plain(local) {
        return None;
    }
    Some(FlowKey {
        network: Network::Tcp,
        src: plain(peer),
        dst,
    })
}

pub(crate) async fn serve(listener: &TcpListener, handoff: &Handoff) {
    let mut backoff = FIRST_ACCEPT_BACKOFF;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                backoff = FIRST_ACCEPT_BACKOFF;
                handoff.take(stream, peer);
            }
            Err(err) if concord_platform::is_lost_connection(&err) => {}
            Err(err) => {
                tracing::warn!("auto-redirect accept failed: {err}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_ACCEPT_BACKOFF);
            }
        }
    }
}
