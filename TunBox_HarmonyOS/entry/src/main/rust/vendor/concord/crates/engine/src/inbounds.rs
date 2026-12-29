//! A profile's `listeners`, `tunnels`, `ss-config` and `vmess-config`, built into the
//! listeners `concord-inbound` runs.

use std::io;
use std::sync::Arc;

use concord_common::{Address, Special};
use concord_config::listener::{
    InboundDefs, ListenerDef, ListenerKind as Def, ProxyServer, ProxyUsers, SkippedListener,
    TunnelDef,
};
use concord_inbound::{ListenerId, NamedListener, ProxyAuth, Service};

use crate::faults::ServiceFault;

pub(crate) type Carried = concord_proxy::server::Carried;

pub(crate) struct BuildEnv<'a> {
    pub home: &'a Arc<concord_platform::HomeDir>,
    pub installed: &'a Carried,
    pub carried: &'a mut Carried,
    pub clock: &'a Arc<concord_common::ClockOffset>,
    pub tasks: &'a concord_common::Tasks,
    pub resolver: &'a Arc<dyn concord_common::HostResolver>,
    pub trust: &'a Arc<concord_tls::TrustStore>,
}

#[derive(Default)]
pub(crate) struct Inbounds {
    pub listeners: Vec<NamedListener>,
    pub unbuilt: Vec<ServiceFault>,
}

pub(crate) fn build(defs: &InboundDefs, env: &mut BuildEnv<'_>) -> Inbounds {
    let mut built = Inbounds::default();
    for skipped in &defs.skipped {
        let id = match skipped {
            SkippedListener::Named(name) => ListenerId::Named(Arc::from(name.as_str())),
            SkippedListener::Default(key) => ListenerId::Default(key),
        };
        declare(&id, env);
    }
    for def in &defs.listeners {
        let id = match def.default_of {
            Some(key) => ListenerId::Default(key),
            None => ListenerId::Named(Arc::from(def.name.as_str())),
        };
        declare(&id, env);
        match service(def, &id, env) {
            Ok(service) => built.listeners.push(NamedListener {
                id,
                name: Arc::from(def.name.as_str()),
                label: format!("{} {}", def.kind.type_name(), def.name),
                binds: def.binds.addrs(),
                routing_mark: def.routing_mark,
                special: special(def.proxy.as_deref(), def.rule.as_deref()),
                service,
            }),
            Err(reason) => {
                let message = format!("listener {} is not started: {reason}", def.name);
                tracing::warn!("{message}");
                let address = def.binds.addrs().first().map(ToString::to_string);
                built.unbuilt.push(ServiceFault::listener(
                    &id,
                    address.unwrap_or_default(),
                    io::ErrorKind::Other,
                    message,
                ));
            }
        }
    }
    for tunnel in &defs.tunnels {
        let key = tunnel_key(tunnel);
        built.listeners.push(NamedListener {
            id: ListenerId::Tunnel(Arc::from(key.as_str())),
            name: Arc::from(""),
            label: format!("Tunnel {key}"),
            binds: vec![tunnel.address],
            routing_mark: 0,
            special: special(tunnel.proxy.as_deref(), None),
            service: Service::Tunnel {
                tcp: tunnel.networks.tcp,
                udp: tunnel.networks.udp,
                target: Address::new(&tunnel.target.host, tunnel.target.port),
            },
        });
    }
    built
}

/// Keeps what the listener of `id` has seen, whether or not a server is built for it.
fn declare(id: &ListenerId, env: &mut BuildEnv<'_>) {
    if let Some(keep) = keep_of(id) {
        env.carried.declare(env.installed, &keep);
    }
}

fn special(proxy: Option<&str>, rules: Option<&str>) -> Option<Arc<Special>> {
    (proxy.is_some() || rules.is_some()).then(|| {
        Arc::new(Special {
            proxy: proxy.map(Arc::from),
            rules: rules.map(Arc::from),
        })
    })
}

fn tunnel_key(tunnel: &TunnelDef) -> String {
    let network = match (tunnel.networks.tcp, tunnel.networks.udp) {
        (true, true) => "tcp/udp",
        (true, false) => "tcp",
        (false, true) => "udp",
        (false, false) => "none",
    };
    let target = Address::new(&tunnel.target.host, tunnel.target.port);
    match &tunnel.proxy {
        Some(proxy) => format!("{network},{},{target},{proxy}", tunnel.address),
        None => format!("{network},{},{target}", tunnel.address),
    }
}

#[derive(Debug, thiserror::Error)]
enum ListenerBuildError {
    #[error("invalid target {0}")]
    Target(String),
    #[error("{0} is not served yet")]
    NotServed(&'static str),
    #[error(transparent)]
    Server(#[from] concord_proxy::server::ServerError),
}

fn service(
    def: &ListenerDef,
    id: &ListenerId,
    env: &mut BuildEnv<'_>,
) -> Result<Service, ListenerBuildError> {
    Ok(match &def.kind {
        Def::Http(server) => Service::Http(plain(server)),
        Def::Socks(server) => Service::Socks {
            auth: plain(server),
            udp: server.udp,
        },
        Def::Mixed(server) => Service::Mixed {
            auth: plain(server),
            udp: server.udp,
        },
        Def::Redir => Service::Redir { udp: false },
        Def::TProxy { udp } => Service::TProxy { udp: *udp },
        Def::Tunnel { networks, target } => Service::Tunnel {
            tcp: networks.tcp,
            udp: networks.udp,
            target: Address::parse(target)
                .ok_or_else(|| ListenerBuildError::Target(target.clone()))?,
        },
        other => match protocol(other, id, env)? {
            Some(protocol) => Service::Protocol(protocol),
            None => return Err(ListenerBuildError::NotServed(other.type_name())),
        },
    })
}

/// What a listener's server state is carried under across reloads; `None` for the ports
/// that keep none.
pub(crate) fn keep_of(id: &ListenerId) -> Option<concord_proxy::server::Keep> {
    use concord_proxy::server::Keep;
    match id {
        ListenerId::Named(name) => Some(Keep::Named(name.clone())),
        ListenerId::Default(key) => Some(Keep::Default(key)),
        ListenerId::Global(_) | ListenerId::Tunnel(_) => None,
    }
}

fn protocol(
    def: &Def,
    id: &ListenerId,
    env: &mut BuildEnv<'_>,
) -> Result<Option<concord_inbound::Protocol>, ListenerBuildError> {
    let Some(keep) = keep_of(id) else {
        return Ok(None);
    };
    let mut server_env = concord_proxy::server::ServerEnv {
        home: env.home,
        tasks: env.tasks,
        keep: &keep,
        installed: env.installed,
        carried: env.carried,
        clock: env.clock,
        resolver: Some(env.resolver),
        trust: Some(env.trust),
    };
    Ok(concord_proxy::server::build(def, &mut server_env)?)
}

fn plain(server: &ProxyServer) -> ProxyAuth {
    match &server.users {
        ProxyUsers::Global => ProxyAuth::Global,
        ProxyUsers::Open => ProxyAuth::Open,
        ProxyUsers::Own(users) => ProxyAuth::Own(users.clone()),
    }
}
