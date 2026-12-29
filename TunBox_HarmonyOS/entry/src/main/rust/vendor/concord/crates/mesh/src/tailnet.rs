//! The current view of a tailnet: the last digest its node sent and what follows from it.

use std::net::IpAddr;
use std::sync::Arc;

use crate::claims::{Claims, LeftOut};
use crate::digest::Digest;
use crate::remembered::{SuffixStore, SuffixWrite};

#[derive(Debug, Default)]
pub struct Snapshot {
    pub digest: Digest,
    pub claims: Claims,
    pub reported: bool,
}

/// Snapshot writes are serialized by the owning slot state.
pub(crate) struct Tailnet {
    snapshot: Arc<Snapshot>,
    store: Arc<SuffixStore>,
    /// The routes last left out, each reported once for as long as it stays so.
    warned: Vec<String>,
}

impl Tailnet {
    pub(crate) fn ephemeral() -> Tailnet {
        Self::from_store(SuffixStore::ephemeral())
    }

    /// Creates a fresh unsettled `Tailnet` sharing an existing `SuffixStore` owner (zero disk I/O).
    pub(crate) fn from_store(store: Arc<SuffixStore>) -> Tailnet {
        Tailnet {
            snapshot: Arc::default(),
            store,
            warned: Vec::new(),
        }
    }

    /// Creates a fresh unsettled `Tailnet` for the next generation on the same slot sharing the
    /// exact same `SuffixStore` write owner (preserving monotonic seq and in-flight/committed disk
    /// state with zero disk I/O).
    pub(crate) fn reset_preserving_suffixes(&self) -> Tailnet {
        Self::from_store(self.store.clone())
    }

    pub(crate) fn store(&self) -> Arc<SuffixStore> {
        self.store.clone()
    }

    /// Latest authoritative suffixes remembered for this tailnet (pending or committed).
    pub(crate) fn current_suffixes(&self) -> Vec<String> {
        self.store.snapshot()
    }

    /// Parses and applies a netmap digest without performing any disk I/O under locks; returns an
    /// optional ordered `SuffixWrite` for the caller to run on a blocking worker off-lock.
    pub(crate) fn plan_update(
        &mut self,
        digest: &str,
        links: &[(IpAddr, u8)],
    ) -> Result<Option<SuffixWrite>, serde_json::Error> {
        let digest: Digest = serde_json::from_str(digest)?;
        let claims = Claims::new(&digest, links);
        for LeftOut { route, link } in self.newly_left_out(&claims) {
            tracing::warn!(
                "[Tailscale] the route {route} is left out: it overlaps this device's own network {link}"
            );
        }
        let persist = if digest.running() {
            self.store.plan_write(claims.suffixes())
        } else if !digest.starting() {
            self.store.plan_write(&[])
        } else {
            None
        };
        self.snapshot = Arc::new(Snapshot {
            digest,
            claims,
            reported: true,
        });
        Ok(persist)
    }

    /// The routes `claims` leaves out that the last digest did not, which are the ones to
    /// report: a route stays reported for as long as it stays out.
    fn newly_left_out(&mut self, claims: &Claims) -> Vec<LeftOut> {
        let known = |left: &&LeftOut| !self.warned.contains(&left.route);
        let new: Vec<LeftOut> = claims.left_out().iter().filter(known).cloned().collect();
        self.warned = claims
            .left_out()
            .iter()
            .map(|left| left.route.clone())
            .collect();
        new
    }

    pub(crate) fn settle_failed(&mut self) {
        self.snapshot = Arc::new(Snapshot {
            digest: Digest {
                state: "Stopped".into(),
                ..Digest::default()
            },
            claims: Claims::default(),
            reported: true,
        });
    }

    /// Holds remembered suffixes in `Unsettled` while a staged reload is waiting to restart.
    pub(crate) fn set_pending_restart(&mut self) {
        self.snapshot = Arc::default();
    }

    pub(crate) fn refresh_links(&mut self, links: &[(IpAddr, u8)]) {
        let current = self.snapshot.clone();
        if !current.reported || !current.digest.running() {
            return;
        }
        let claims = Claims::new(&current.digest, links);
        for LeftOut { route, link } in self.newly_left_out(&claims) {
            tracing::warn!(
                "[Tailscale] the route {route} is left out: it overlaps this device's own network {link}"
            );
        }
        self.snapshot = Arc::new(Snapshot {
            digest: current.digest.clone(),
            claims,
            reported: true,
        });
    }

    pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.clone()
    }

    pub(crate) fn is_unsettled(&self) -> bool {
        let snapshot = &self.snapshot;
        !snapshot.reported || snapshot.digest.starting()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::mesh::NameClaim;
    use concord_common::sync::lock;
    use serde_json::json;

    use super::*;
    use crate::remembered::testing::MemoryFile;
    use crate::slot::{SlotEvent, TailnetSlot};

    fn running() -> String {
        json!({
            "state": "Running",
            "magic_dns_suffix": "tail.example",
            "self": {"id": "s", "name": "laptop", "dns_name": "laptop.tail.example", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "a", "name": "phone", "dns_name": "phone.tail.example", "addrs": ["100.64.0.2"]}],
            "dns": {"search": ["tail.example"], "local": ["tail.example"], "forward": ["corp.example"]},
        })
        .to_string()
    }

    fn started_slot(file: Option<Arc<MemoryFile>>) -> (TailnetSlot, u64) {
        let store = match file {
            Some(f) => SuffixStore::open_for_test(f),
            None => SuffixStore::ephemeral(),
        };
        let tailnet = Tailnet::from_store(store);
        let slot = TailnetSlot::new_for_unit(tailnet);
        let generation = slot.start_for_unit();
        (slot, generation)
    }

    #[tokio::test]
    async fn a_tailnet_never_joined_holds_and_waits_for_nothing() {
        let file = Arc::new(MemoryFile::default());
        let (slot, _) = started_slot(Some(file));
        let claims = slot.scoped_claims();
        assert_eq!(claims.name("phone.tail.example"), NameClaim::No);
        assert_eq!(claims.addr("100.64.0.2".parse().unwrap()), None);
        assert!(!claims.has_subnets());
    }

    #[tokio::test]
    async fn after_a_restart_the_last_suffixes_wait_for_the_node() {
        let file = Arc::new(MemoryFile::default());
        {
            let store = SuffixStore::open_for_test(file.clone());
            let mut tn = Tailnet::from_store(store);
            if let Some(w) = tn.plan_update(&running(), &[]).unwrap() {
                assert!(w.commit());
            }
        }

        let (again, generation) = started_slot(Some(file));
        let claims = again.scoped_claims();
        assert_eq!(claims.name("phone.tail.example"), NameClaim::Unsettled);
        assert_eq!(claims.name("git.corp.example"), NameClaim::Unsettled);
        assert_eq!(claims.name("example.com"), NameClaim::No);
        let _ = again.apply(SlotEvent::Netmap {
            generation,
            json: &json!({"state": "Starting"}).to_string(),
            links: &[],
        });
        assert_eq!(claims.name("phone.tail.example"), NameClaim::Unsettled);
        let _ = again.apply(SlotEvent::Netmap {
            generation,
            json: &running(),
            links: &[],
        });
        assert_eq!(claims.name("phone.tail.example"), NameClaim::Yes);
        assert_eq!(claims.name("phone"), NameClaim::Yes);
        assert_eq!(
            claims.addr("100.64.0.2".parse().unwrap()).as_deref(),
            Some("phone")
        );
    }

    #[tokio::test]
    async fn a_node_that_needs_its_user_stops_the_wait_and_forgets_the_suffixes() {
        let file = Arc::new(MemoryFile::default());
        {
            let store = SuffixStore::open_for_test(file.clone());
            let mut tn = Tailnet::from_store(store);
            if let Some(w) = tn.plan_update(&running(), &[]).unwrap() {
                assert!(w.commit());
            }
        }

        let (again, generation) = started_slot(Some(file.clone()));
        let claims = again.scoped_claims();
        let login = json!({"state": "NeedsLogin"}).to_string();
        let _ = again.apply(SlotEvent::Netmap {
            generation,
            json: &login,
            links: &[],
        });
        assert_eq!(claims.name("phone.tail.example"), NameClaim::No);
        assert_eq!(again.snapshot().digest.state, "NeedsLogin");
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&file.content).is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("NeedsLogin did not remove remembered suffixes file");
        let (fresh, _) = started_slot(Some(file));
        assert_eq!(
            fresh.scoped_claims().name("phone.tail.example"),
            NameClaim::No
        );
    }

    #[tokio::test]
    async fn a_digest_that_does_not_parse_changes_nothing() {
        let (slot, generation) = started_slot(None);
        let _ = slot.apply(SlotEvent::Netmap {
            generation,
            json: &running(),
            links: &[],
        });
        assert!(matches!(
            slot.apply(SlotEvent::Netmap {
                generation,
                json: "{",
                links: &[],
            }),
            crate::slot::ApplyResult::BadDigest(_)
        ));
        assert_eq!(
            slot.scoped_claims().name("phone.tail.example"),
            NameClaim::Yes
        );
    }

    #[tokio::test(start_paused = true)]
    async fn settled_waits_for_the_node_to_say_where_it_stands() {
        let (slot, generation) = started_slot(None);
        let claims = slot.scoped_claims();
        let waiting = tokio::spawn({
            let claims = claims.clone();
            async move { claims.settled().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = slot.apply(SlotEvent::Netmap {
            generation,
            json: &json!({"state": "Starting"}).to_string(),
            links: &[],
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished());
        let _ = slot.apply(SlotEvent::Netmap {
            generation,
            json: &running(),
            links: &[],
        });
        waiting.await.unwrap();
        claims.settled().await;
    }

    #[test]
    fn a_route_left_out_is_reported_once_while_it_stays_out_whatever_address_the_device_has() {
        let overlapping = json!({
            "state": "Running",
            "self": {"id": "s", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "b", "name": "router", "addrs": ["100.64.0.3"], "routes": ["192.168.1.0/24"]}],
        })
        .to_string();
        let mut tailnet = Tailnet::ephemeral();
        let mut reported = |link: &str| {
            let digest: Digest = serde_json::from_str(&overlapping).unwrap();
            let claims = Claims::new(&digest, &[(link.parse().unwrap(), 24)]);
            tailnet.newly_left_out(&claims).len()
        };
        assert_eq!(reported("192.168.1.20"), 1);
        assert_eq!(reported("192.168.1.20"), 0);
        assert_eq!(reported("192.168.1.77"), 0);
        assert_eq!(reported("192.168.9.20"), 0);
        assert_eq!(reported("192.168.1.20"), 1);
    }

    #[tokio::test]
    async fn refresh_links_rebuilds_claims_from_the_latest_digest() {
        let (slot, generation) = started_slot(None);
        for (suffix, route) in [
            ("old.example", "10.1.0.0/16"),
            ("new.example", "10.2.0.0/16"),
        ] {
            assert!(matches!(
                slot.apply(SlotEvent::Netmap {
                    generation,
                    json: &json!({
                        "state": "Running",
                        "self": {"id": "s", "addrs": ["100.64.0.1"]},
                        "peers": [{"id": "b", "name": "router", "addrs": ["100.64.0.3"], "routes": [route]}],
                        "dns": {"forward": [suffix]}
                    }).to_string(),
                    links: &[],
                }),
                crate::slot::ApplyResult::Applied
            ));
        }
        let claims = slot.scoped_claims();
        let new_subnet = "10.2.0.5".parse().unwrap();
        assert!(claims.addr(new_subnet).is_some());
        slot.apply(SlotEvent::RefreshLinks {
            links: &[(new_subnet, 16)],
        });
        assert_eq!(claims.name("a.old.example"), NameClaim::No);
        assert_eq!(claims.name("a.new.example"), NameClaim::Yes);
        assert_eq!(claims.addr(new_subnet), None);
    }
}
