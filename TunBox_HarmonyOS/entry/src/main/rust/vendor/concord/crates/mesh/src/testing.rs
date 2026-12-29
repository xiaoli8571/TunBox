use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, EventSink, HostResolver, IpVersion, LookupIps, NodeDialer,
    PacketSession, SockOpts, SocketFactory,
};
#[cfg(test)]
use concord_common::{FlowKey, ProcessInfo, RawSocket, Tasks};
#[cfg(test)]
use concord_platform::{InterfaceInfo, Platform};
use tokio::net::{TcpStream, UdpSocket};
#[cfg(test)]
use tokio_util::sync::CancellationToken;
#[cfg(test)]
use tokio_util::task::TaskTracker;

#[cfg(test)]
pub(crate) fn login_ready(url: &str) -> String {
    serde_json::json!({"state": "ready", "url": url}).to_string()
}

#[cfg(test)]
pub(crate) struct Tracked {
    pub(crate) tasks: Tasks,
    pub(crate) token: CancellationToken,
    pub(crate) tracker: TaskTracker,
}

#[cfg(test)]
impl Tracked {
    pub(crate) fn new() -> Self {
        let token = CancellationToken::new();
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        Self {
            tasks,
            token,
            tracker,
        }
    }
}

struct NoSockets;

#[async_trait]
impl SocketFactory for NoSockets {
    async fn connect_tcp(&self, _target: SocketAddr, _opts: &SockOpts) -> io::Result<TcpStream> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn bind_udp(&self, _peer: IpAddr, _opts: &SockOpts) -> io::Result<UdpSocket> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct NoResolver;

#[async_trait]
impl HostResolver for NoResolver {
    async fn lookup(
        &self,
        _host: &str,
        _version: IpVersion,
        _initiator: concord_common::Initiator,
    ) -> io::Result<LookupIps> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct NoNodes;

#[async_trait]
impl NodeDialer for NoNodes {
    async fn dial_via(
        &self,
        _name: &str,
        _cx: &DialCx<'_>,
        _dst: &Address,
    ) -> io::Result<BoxStream> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    async fn associate_via(
        &self,
        _name: &str,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct QuietEvents;

impl EventSink for QuietEvents {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: concord_common::CoreEvent) {}
}

#[cfg(test)]
struct TestPlatform;

#[cfg(test)]
#[async_trait]
impl Platform for TestPlatform {
    fn protect(&self, _socket: RawSocket) -> concord_platform::Protection {
        concord_platform::Protection::Protected
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }
}

pub(crate) fn test_env() -> DialEnv {
    DialEnv {
        sockets: Arc::new(NoSockets),
        resolver: Arc::new(NoResolver),
        nodes: Arc::new(NoNodes),
        events: Arc::new(QuietEvents),
        sock_opts: SockOpts::default(),
        tcp_concurrent: false,
        ipv6: true,
        mesh: None,
    }
}

#[cfg(test)]
pub(crate) fn test_platform() -> Arc<dyn Platform> {
    Arc::new(TestPlatform)
}

/// Records which UDP associations a port table has open, the observable half of admission.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct AdmissionProbe {
    opened: std::sync::Mutex<Vec<Arc<ProbeAssoc>>>,
}

#[cfg(test)]
#[derive(Default)]
struct ProbeAssoc(std::sync::atomic::AtomicBool);

#[cfg(test)]
impl concord_common::UdpAssoc for ProbeAssoc {
    fn handle(
        &self,
        _flow: concord_common::UdpFlow<'_>,
        _payload: concord_common::UdpPayload<'_>,
        _reply: &Arc<dyn concord_common::UdpReply>,
    ) {
    }

    fn close(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
impl concord_common::FlowHandler for AdmissionProbe {
    fn handle_tcp(&self, _meta: concord_common::FlowMeta, _stream: BoxStream) {}

    fn handle_udp(
        &self,
        _flow: concord_common::UdpFlow<'_>,
        _payload: concord_common::UdpPayload<'_>,
        _reply: &Arc<dyn concord_common::UdpReply>,
    ) {
    }

    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn concord_common::UdpAssoc>> {
        let assoc = Arc::new(ProbeAssoc::default());
        concord_common::sync::lock(&self.opened).push(assoc.clone());
        Some(assoc)
    }
}

#[cfg(test)]
impl AdmissionProbe {
    pub(crate) fn inbound(self: &Arc<Self>, udp: &[u16]) -> crate::slot::Inbound {
        crate::slot::Inbound {
            ports: concord_common::mesh::InboundPorts {
                udp: udp.iter().copied().collect(),
                ..Default::default()
            },
            handler: self.clone(),
        }
    }

    pub(crate) fn opened(&self) -> usize {
        concord_common::sync::lock(&self.opened).len()
    }

    pub(crate) fn open(&self) -> usize {
        let opened = concord_common::sync::lock(&self.opened);
        let closed = |assoc: &&Arc<ProbeAssoc>| assoc.0.load(std::sync::atomic::Ordering::SeqCst);
        opened.len() - opened.iter().filter(closed).count()
    }
}
