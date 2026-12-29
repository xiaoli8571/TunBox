use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::serve::{OnUdp, Protocol, UdpEndpointService};
use concord_common::{Address, InboundKind, Special};

use crate::{ListenSpec, ListenerKind};

/// What a listener is keyed by across reloads: the fixed ports by their kind, a profile's
/// listeners by name, its tunnels by everything they are.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ListenerId {
    Global(ListenerKind),
    Named(Arc<str>),
    /// The listener `ss-config` or `vmess-config` opens, apart from the named ones.
    Default(&'static str),
    Tunnel(Arc<str>),
}

/// One profile listener or tunnel, built by the engine from its definition.
#[derive(Clone)]
pub struct NamedListener {
    pub id: ListenerId,
    /// `in-name`; empty for a top-level tunnel, which mihomo names nothing.
    pub name: Arc<str>,
    /// What the log and the start error call it.
    pub label: String,
    pub binds: Vec<SocketAddr>,
    pub routing_mark: u32,
    pub special: Option<Arc<Special>>,
    pub service: Service,
}

/// Who an HTTP or SOCKS listener asks for credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyAuth {
    /// The profile's `authentication`, with the LAN lists and `skip-auth-prefixes`, which
    /// mihomo applies only to a listener that uses this store.
    Global,
    Open,
    Own(Vec<(String, String)>),
}

#[derive(Clone)]
pub enum Service {
    Http(ProxyAuth),
    Socks {
        auth: ProxyAuth,
        udp: bool,
    },
    Mixed {
        auth: ProxyAuth,
        udp: bool,
    },
    /// `udp` answers UDP beside it as a TProxy port, which mihomo does for the global
    /// redirect port only.
    Redir {
        udp: bool,
    },
    TProxy {
        udp: bool,
    },
    Tunnel {
        tcp: bool,
        udp: bool,
        target: Address,
    },
    Protocol(Protocol),
}

/// The protocol a service speaks to its clients. A port that comes to speak another is a new
/// endpoint: a client part way through one protocol's handshake is never let in by another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Speaks {
    Http,
    Socks,
    Mixed,
    Redir,
    TProxy,
    Tunnel,
    Protocol(InboundKind),
}

/// The sockets a service needs; a change here or in the address rebinds the port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sockets {
    pub(crate) tcp: Tcp,
    pub(crate) udp: Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tcp {
    None,
    Plain,
    /// Accepts connections NAT redirected to it and asks the kernel where they were going.
    Redirect,
    /// `IP_TRANSPARENT`, accepting connections to any address.
    TProxy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Udp {
    None,
    /// Bound beside the TCP port; failing to bind it fails the port.
    Plain,
    /// A transparent socket beside the TCP port; failing to bind it only warns.
    Transparent,
    /// Handed whole to a protocol; its running owner decides on reload whether the socket stays.
    Endpoint,
}

impl Sockets {
    pub(crate) fn needs_transparent(self) -> bool {
        matches!(self.tcp, Tcp::Redirect | Tcp::TProxy) || self.udp == Udp::Transparent
    }
}

impl Service {
    pub(crate) fn speaks(&self) -> Speaks {
        match self {
            Service::Http(_) => Speaks::Http,
            Service::Socks { .. } => Speaks::Socks,
            Service::Mixed { .. } => Speaks::Mixed,
            Service::Redir { .. } => Speaks::Redir,
            Service::TProxy { .. } => Speaks::TProxy,
            Service::Tunnel { .. } => Speaks::Tunnel,
            Service::Protocol(protocol) => Speaks::Protocol(protocol.kind),
        }
    }

    pub(crate) fn sockets(&self) -> Sockets {
        let (tcp, udp) = match self {
            Service::Http(_) | Service::Socks { .. } | Service::Mixed { .. } => {
                (Tcp::Plain, Udp::None)
            }
            Service::Redir { udp } => (Tcp::Redirect, transparent(*udp)),
            Service::TProxy { udp } => (Tcp::TProxy, transparent(*udp)),
            Service::Tunnel { tcp, udp, .. } => (stream(*tcp), plain(*udp)),
            Service::Protocol(protocol) => (
                stream(protocol.stream.is_some()),
                match &protocol.udp {
                    None => Udp::None,
                    Some(OnUdp::Datagram(_)) => Udp::Plain,
                    Some(OnUdp::Endpoint(_)) => Udp::Endpoint,
                },
            ),
        };
        Sockets { tcp, udp }
    }

    pub(crate) fn endpoint(&self) -> Option<&UdpEndpointService> {
        match self {
            Service::Protocol(Protocol {
                udp: Some(OnUdp::Endpoint(service)),
                ..
            }) => Some(service),
            _ => None,
        }
    }

    pub(crate) fn auth(&self) -> Option<&ProxyAuth> {
        match self {
            Service::Http(auth) | Service::Socks { auth, .. } | Service::Mixed { auth, .. } => {
                Some(auth)
            }
            _ => None,
        }
    }

    /// The global port of `kind`, as mihomo opens it from the profile's ports.
    pub(crate) fn global(kind: ListenerKind) -> Self {
        let auth = ProxyAuth::Global;
        match kind {
            ListenerKind::Mixed => Service::Mixed { auth, udp: true },
            ListenerKind::Http => Service::Http(auth),
            ListenerKind::Socks => Service::Socks { auth, udp: true },
            ListenerKind::Redir => Service::Redir { udp: true },
            ListenerKind::TProxy => Service::TProxy { udp: true },
        }
    }
}

/// A port that a config's listeners bind, with what binds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldPort {
    pub label: String,
    pub port: u16,
    pub tcp: bool,
    pub udp: bool,
}

/// The ports `spec` and `named` bind by number. A port left to the system is not among them,
/// nor the sockets a SOCKS association opens for itself.
pub fn held_ports(spec: &ListenSpec, named: &[NamedListener]) -> Vec<HeldPort> {
    let held = |label: &str, port: u16, service: &Service| {
        let Sockets { tcp, udp } = service.sockets();
        (port != 0).then(|| HeldPort {
            label: label.to_owned(),
            port,
            tcp: tcp != Tcp::None,
            udp: udp != Udp::None,
        })
    };
    let global = ListenerKind::ALL
        .into_iter()
        .filter_map(|kind| held(kind.label(), spec.port(kind)?, &Service::global(kind)));
    let named = named.iter().flat_map(|listener| {
        let binds = listener.binds.iter();
        binds.filter_map(move |addr| held(&listener.label, addr.port(), &listener.service))
    });
    global.chain(named).collect()
}

fn stream(on: bool) -> Tcp {
    if on { Tcp::Plain } else { Tcp::None }
}

fn plain(on: bool) -> Udp {
    if on { Udp::Plain } else { Udp::None }
}

fn transparent(on: bool) -> Udp {
    if on { Udp::Transparent } else { Udp::None }
}
