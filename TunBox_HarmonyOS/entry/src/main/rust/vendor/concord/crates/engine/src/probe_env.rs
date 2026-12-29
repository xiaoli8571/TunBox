use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{Address, RouteStamp, Tasks};
use concord_tls::TrustStore;
use concord_tunnel::Tunnel;

use crate::probe::{Dialed, ProbeEnv};
use crate::proxy_tasks::ProxyTasks;
use crate::resources::TunnelFetcher;
use crate::route::RouteCounters;

pub(crate) struct TunnelProbes {
    pub tunnel: Tunnel,
    pub tasks: Arc<ProxyTasks>,
    pub route: Arc<RouteCounters>,
    pub fetcher: Arc<TunnelFetcher>,
}

#[async_trait]
impl ProbeEnv for TunnelProbes {
    async fn dial(&self, target: &Address, proxy: Option<&str>) -> io::Result<Dialed> {
        let (stream, chains, route) = self.tunnel.dial_probe(target, proxy).await?;
        Ok(Dialed {
            stream,
            chains: chains.iter().map(ToString::to_string).collect(),
            route,
        })
    }

    async fn route(&self, target: &Address, proxy: Option<&str>) -> Option<String> {
        self.tunnel.probe_route(target, proxy).await
    }

    fn knows(&self, proxy: &str) -> bool {
        self.tunnel
            .runtime()
            .is_some_and(|runtime| runtime.outbounds.node(proxy).is_some())
    }

    fn stamp(&self) -> RouteStamp {
        self.route.stamp()
    }

    fn trust(&self) -> Arc<TrustStore> {
        self.fetcher.identity.load().trust.clone()
    }

    fn tasks(&self) -> Tasks {
        self.tasks.tasks()
    }

    async fn resumed(&self) {
        self.tunnel.resumed().await;
    }
}
