use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use concord_common::serve::InboundCx;
pub(crate) use concord_common::serve::{HANDSHAKE_TIMEOUT, Peer};
use concord_common::sync;
use concord_common::{
    Address, Answer, BoxStream, FlowHandler, FlowMeta, InboundInfo, InboundKind, Network, Special,
};
use tokio_util::sync::CancellationToken;

use crate::listener::Service;
use crate::socks_udp::AssocGate;
use crate::spec::{Asks, Authenticated, Authenticator, CredentialPolicy, Policy};

pub type TlsFuture = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

/// Client TLS handshake used by the HTTP forward proxy for `https://` requests
/// and `https://` / `wss://` upgrades.
pub trait TlsDialer: Send + Sync + 'static {
    fn connect(&self, stream: BoxStream, server_name: String) -> TlsFuture;
}

/// The policy, flow handler and optional client TLS dialer a reload gives its ports as one
/// unit.
pub(crate) struct Snapshot {
    pub(crate) handler: Arc<dyn FlowHandler>,
    pub(crate) policy: Arc<Policy>,
    pub(crate) tls: Option<Arc<dyn TlsDialer>>,
}

/// One listener's view: its inbound name (`in-name`), its `rule` and `proxy`, and the
/// reload snapshot pinned when its [`Live`] generation was published.
pub(crate) struct ListenCtx {
    pub(crate) snapshot: Arc<Snapshot>,
    pub(crate) name: Arc<str>,
    pub(crate) special: Option<Arc<Special>>,
}

#[derive(Clone, Copy)]
pub(crate) enum LanCheck {
    Bypass,
    Global,
}

impl LanCheck {
    pub(crate) fn allows(self, policy: &Policy, ip: std::net::IpAddr) -> bool {
        matches!(self, Self::Bypass) || policy.admits(ip)
    }

    pub(crate) fn enforces_policy_auth(self, policy: &Policy, ip: std::net::IpAddr) -> bool {
        matches!(self, Self::Global) && policy.authenticator(ip).is_some()
    }
}

pub(crate) enum Auth {
    /// `authentication`, `skip-auth-prefixes`, the LAN lists and the host credential.
    Global,
    Open,
    Own(Authenticator),
}

impl Auth {
    pub(crate) fn lan_check(&self) -> LanCheck {
        match self {
            Self::Global => LanCheck::Global,
            Self::Open | Self::Own(_) => LanCheck::Bypass,
        }
    }

    pub(crate) fn credentials<'a>(
        &'a self,
        policy: &'a Policy,
        ip: std::net::IpAddr,
    ) -> CredentialPolicy<'a> {
        let (auth, host) = match self {
            Auth::Global => (policy.authenticator(ip), policy.host(ip)),
            Auth::Open => (None, None),
            Auth::Own(own) => (Some(own), None),
        };
        CredentialPolicy::from_parts(auth, host)
    }
}

/// The logins a client of one listener is checked against, read from the port it came in on
/// each time it is asked: none once a reload has retired the port.
#[derive(Clone, Copy)]
pub(crate) struct Credentials<'a> {
    pub(crate) port: &'a Slot,
    pub(crate) ip: std::net::IpAddr,
}

impl Asks for Credentials<'_> {
    fn requires(self) -> bool {
        self.port
            .admitting()
            .is_none_or(|live| live.credentials(self.ip).requires())
    }

    fn authenticate(self, credentials: Option<(&[u8], &[u8])>) -> Option<Authenticated> {
        let live = self.port.admitting()?;
        live.credentials(self.ip).authenticate(credentials)
    }
}

/// What one port serves now; a reload that keeps the port swaps it whole.
pub(crate) struct Live {
    pub(crate) tcp: Arc<ListenCtx>,
    /// mihomo names the UDP of a global mixed port `DEFAULT-SOCKS` and that of a redirect
    /// port `DEFAULT-TPROXY`.
    pub(crate) udp: Arc<ListenCtx>,
    pub(crate) auth: Auth,
    pub(crate) service: Arc<Service>,
    pub(crate) mark: u32,
    pub(crate) assoc_gate: AssocGate,
    pub(crate) cx: Arc<InboundCx>,
}

impl Live {
    /// The logins this endpoint checks a client from `ip` against.
    pub(crate) fn credentials(&self, ip: std::net::IpAddr) -> CredentialPolicy<'_> {
        self.auth.credentials(&self.tcp.snapshot.policy, ip)
    }
}

/// What a port serves, until `retired` is cancelled as a reload drops it.
pub(crate) struct Slot {
    live: RwLock<Arc<Live>>,
    retired: CancellationToken,
}

impl Slot {
    pub(crate) fn new(live: Arc<Live>, retired: CancellationToken) -> Self {
        Slot {
            live: RwLock::new(live),
            retired,
        }
    }

    pub(crate) fn load(&self) -> Arc<Live> {
        sync::read(&self.live).clone()
    }

    /// What the port serves, read whole before its lifetime is checked: none once it is
    /// retired, so a client is never let in by one reload's endpoint and another's policy.
    pub(crate) fn admitting(&self) -> Option<Arc<Live>> {
        let live = self.load();
        (!self.retired.is_cancelled()).then_some(live)
    }

    pub(crate) fn store(&self, live: Arc<Live>) {
        *sync::write(&self.live) = live;
    }
}

/// Who a proxy client proved to be: the user it named, or the host itself, which names none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Client {
    pub(crate) user: Option<Arc<str>>,
    pub(crate) host: bool,
}

impl Default for Client {
    fn default() -> Self {
        Self::ANONYMOUS
    }
}

impl Client {
    pub(crate) const ANONYMOUS: Self = Client {
        user: None,
        host: false,
    };

    pub(crate) fn host() -> Self {
        Client {
            user: None,
            host: true,
        }
    }
}

impl ListenCtx {
    pub(crate) fn tcp_meta(
        &self,
        kind: InboundKind,
        peer: &Peer,
        dst: Address,
        client: Client,
    ) -> FlowMeta {
        FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: self.inbound_for(kind, Some(peer.local), &client),
            src: peer.src,
            dst,
        }
    }

    pub(crate) fn inbound_for(
        &self,
        kind: InboundKind,
        local: Option<SocketAddr>,
        client: &Client,
    ) -> InboundInfo {
        let mut inbound = self.inbound(kind, local, client.user.clone());
        inbound.host = client.host;
        inbound
    }

    pub(crate) fn inbound(
        &self,
        kind: InboundKind,
        local: Option<SocketAddr>,
        user: Option<Arc<str>>,
    ) -> InboundInfo {
        InboundInfo {
            kind,
            name: self.name.clone(),
            addr: local,
            user,
            host: false,
            user_agent: None,
            special: self.special.clone(),
            tcp_carried: false,
        }
    }

    pub(crate) fn hand_off(&self, meta: FlowMeta, stream: BoxStream) {
        self.snapshot.handler.handle_tcp(meta, stream);
    }

    pub(crate) fn hand_off_answering(
        &self,
        meta: FlowMeta,
        stream: BoxStream,
        answer: Box<dyn Answer>,
    ) {
        self.snapshot
            .handler
            .handle_tcp_answering(meta, stream, answer);
    }

    pub(crate) fn tls(&self) -> Option<&Arc<dyn TlsDialer>> {
        self.snapshot.tls.as_ref()
    }
}

/// A trailing dot is trimmed from a name as the Go inbound does (`#737`).
pub(crate) fn dst_address(host: &str, port: u16) -> Address {
    Address::new(host.trim_end_matches('.'), port)
}

pub(crate) fn user_of(user: &str) -> Option<Arc<str>> {
    (!user.is_empty()).then(|| Arc::from(user))
}

#[cfg(test)]
impl Client {
    pub(crate) fn named(user: &str) -> Self {
        Client {
            user: user_of(user),
            host: false,
        }
    }
}

#[cfg(test)]
mod fixtures {
    use std::sync::Arc;

    use concord_common::{BoxStream, FlowHandler, FlowMeta, UdpFlow, UdpPayload, UdpReply};

    use super::Snapshot;
    use crate::spec::Policy;

    /// A handler that drops every flow, for a fixture that serves none.
    struct Unset;

    impl FlowHandler for Unset {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
        }
    }

    impl Snapshot {
        pub(crate) fn unset() -> Arc<Snapshot> {
            Arc::new(Snapshot {
                handler: Arc::new(Unset),
                policy: Arc::new(Policy::from_spec(&crate::ListenSpec::default())),
                tls: None,
            })
        }
    }
}
