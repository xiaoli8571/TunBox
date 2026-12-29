use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use concord_common::Address;
use concord_common::sync::lock;
use concord_platform::Platform;
use hickory_proto::op::Message;

use crate::client::{Client, ClientRef};
use crate::dialer::{Connector, Cx, Shared, Via};
use crate::plain::{PlainClient, Transport};
use crate::resolver::batch_exchange;

const REFRESH: Duration = Duration::from_secs(5 * 60);

struct Refreshed {
    at: Instant,
    servers: Vec<SocketAddr>,
}

/// Where `system://` gets its servers: the ones the embedding app handed over
/// when there are some, otherwise what the platform reports. The platform's
/// answer is kept for five minutes, as the Go core keeps the resolv.conf read.
pub(crate) struct SystemServers {
    platform: Arc<dyn Platform>,
    handed_over: Mutex<Option<Vec<SocketAddr>>>,
    refreshed: Mutex<Option<Refreshed>>,
}

impl SystemServers {
    pub(crate) fn new(platform: Arc<dyn Platform>) -> Self {
        SystemServers {
            platform,
            handed_over: Mutex::new(None),
            refreshed: Mutex::new(None),
        }
    }

    pub(crate) fn set(&self, servers: Vec<SocketAddr>) {
        {
            let mut slot = lock(&self.handed_over);
            *slot = Some(servers);
        }
        self.flush();
    }

    pub(crate) fn flush(&self) {
        {
            let mut slot = lock(&self.refreshed);
            *slot = None;
        }
    }

    /// `None` when the only servers the system names are the core's own TUN.
    pub(crate) fn servers(&self) -> Option<Vec<SocketAddr>> {
        if let Some(servers) = lock(&self.handed_over).as_ref() {
            return Some(servers.clone());
        }
        let mut cached = lock(&self.refreshed);
        if let Some(fresh) = cached.as_ref()
            && fresh.at.elapsed() < REFRESH
        {
            return Some(fresh.servers.clone());
        }
        let servers = self.platform.system_dns()?;
        if !servers.is_empty() {
            *cached = Some(Refreshed {
                at: Instant::now(),
                servers: servers.clone(),
            });
        }
        Some(servers)
    }
}

pub(crate) fn udp_client(shared: &Arc<Shared>, addr: SocketAddr) -> ClientRef {
    let connector = Connector::new(Arc::clone(shared), Via::Direct, None);
    Arc::new(PlainClient::new(
        Transport::Udp,
        Address::Socket(addr),
        Arc::new(connector),
    ))
}

pub(crate) struct SystemClient {
    servers: Arc<SystemServers>,
    shared: Arc<Shared>,
    /// Asked in place of the system's servers when those are only the core's own TUN and,
    /// with `any_empty`, when there are none at all.
    fallback: Vec<ClientRef>,
    any_empty: bool,
    clients: Mutex<HashMap<SocketAddr, ClientRef>>,
}

impl SystemClient {
    pub(crate) fn new(
        servers: Arc<SystemServers>,
        shared: Arc<Shared>,
        fallback: Vec<ClientRef>,
        any_empty: bool,
    ) -> Self {
        SystemClient {
            servers,
            shared,
            fallback,
            any_empty,
            clients: Mutex::new(HashMap::new()),
        }
    }

    fn current(&self) -> (Vec<ClientRef>, bool) {
        let found = self.servers.servers();
        let may_fall_back = found.is_none() || self.any_empty;
        let addrs = found.unwrap_or_default();
        if addrs.is_empty() && may_fall_back && !self.fallback.is_empty() {
            return (self.fallback.clone(), true);
        }
        let mut cache = lock(&self.clients);
        let clients = addrs
            .iter()
            .map(|addr| {
                let client = cache.entry(*addr);
                client
                    .or_insert_with(|| udp_client(&self.shared, *addr))
                    .clone()
            })
            .collect();
        cache.retain(|addr, _| addrs.contains(addr));
        (clients, false)
    }
}

#[async_trait]
impl Client for SystemClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let (clients, _) = self.current();
        if clients.is_empty() {
            return Err(io::Error::other("no system DNS servers"));
        }
        batch_exchange(&clients, req, cx)
            .await
            .map(|batch| batch.msg)
    }

    fn address(&self) -> String {
        let (clients, fallback) = self.current();
        let tag = if fallback { "[defaultNS]" } else { "" };
        let list: Vec<String> = clients.iter().map(|client| client.address()).collect();
        format!("system{tag}({})", list.join(","))
    }
}
