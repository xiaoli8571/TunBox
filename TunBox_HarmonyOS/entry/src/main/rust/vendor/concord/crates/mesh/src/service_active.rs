//! The active slot read through `Mesh`; a core reads the slot of the generation it staged.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::mesh::{MeshClaims, NameClaim};
use concord_common::sync::lock;

use super::Mesh;
use crate::tailnet::Snapshot;

impl Mesh {
    pub fn link_changed(&self) {
        self.inner.active.load().link_changed(&*self.platform);
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.inner.active.load().snapshot()
    }

    pub fn configured(&self) -> bool {
        lock(&self.inner.current).spec.is_some()
    }

    pub fn running(&self) -> bool {
        self.inner.active.load().is_running()
    }
}

#[async_trait]
impl MeshClaims for Mesh {
    fn name(&self, host: &str) -> NameClaim {
        self.inner.active.load().name(host)
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.inner.active.load().addr(ip)
    }

    fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.inner.active.load().subnet(ip)
    }

    fn has_subnets(&self) -> bool {
        self.inner.active.load().has_subnets()
    }

    fn completions(&self, host: &str) -> Vec<String> {
        self.inner.active.load().completions(host)
    }

    async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        self.inner.active.load_full().answer(host, query).await
    }

    async fn settled(&self) {
        self.inner.active.load_full().settled().await;
    }
}
