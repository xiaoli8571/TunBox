use std::sync::Arc;
use std::time::Duration;

use concord_common::{Address, Network};

use super::{Found, Outbounds, dummy_flow};
use crate::group::{Group, Policy};
use crate::health::History;
use crate::node::Node;
use crate::selection::Probing;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a pick was refused; mihomo says `Not found group`, `Group is not selectable` and
/// `proxy not exist`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectError {
    NoGroup,
    NotSelectable,
    NoProxy,
}

/// A pick checked against the groups in force and not yet stored.
pub struct Prepared {
    target: Arc<Group>,
    proxy: String,
}

pub struct Staged {
    target: Arc<Group>,
    proxy: String,
    before: String,
    probing: Option<Probing>,
}

impl Outbounds {
    pub fn selections(&self) -> Vec<(String, String)> {
        self.shared.selections.entries()
    }

    /// The saved pick of `group`, empty when it has none.
    pub fn selection(&self, group: &str) -> String {
        self.shared
            .selections
            .get(group)
            .map(|proxy| proxy.to_string())
            .unwrap_or_default()
    }

    pub fn restore_selections(&self, picks: impl IntoIterator<Item = (String, String)>) {
        self.shared
            .selections
            .replace_all(picks.into_iter().filter(|(name, proxy)| {
                !proxy.is_empty()
                    && self
                        .group(name)
                        .is_some_and(|group| group.is_selectable() && group.restore_pick(proxy))
            }));
        if self.groups().iter().any(|group| group.is_smart()) {
            self.shared.request_refresh();
        }
        self.refresh_picks();
    }

    /// Whether routing moved.
    pub async fn select(&self, group: &str, proxy: &str) -> Result<bool, SelectError> {
        let staged = self.stage_selection(group, proxy)?;
        self.probe_selection(&staged).await;
        Ok(self.settle_selection(staged))
    }

    /// [`Self::prepare_selection`] and [`Self::publish_selection`] at once.
    pub fn stage_selection(&self, group: &str, proxy: &str) -> Result<Staged, SelectError> {
        Ok(self.publish_selection(self.prepare_selection(group, proxy)?))
    }

    /// Checks that `proxy` may be picked in `group`, or cleared when empty, and changes
    /// nothing: the pick and the pending one stand until [`Self::publish_selection`].
    pub fn prepare_selection(&self, group: &str, proxy: &str) -> Result<Prepared, SelectError> {
        let target = match self.lookup(group) {
            Some(Found::Node(Node::Group(target))) => target,
            Some(_) => return Err(SelectError::NotSelectable),
            None => return Err(SelectError::NoGroup),
        };
        if !target.is_selectable() {
            return Err(SelectError::NotSelectable);
        }
        if !proxy.is_empty() && !target.lists(&target.members(), proxy) {
            return Err(SelectError::NoProxy);
        }
        Ok(Prepared {
            target,
            proxy: proxy.to_string(),
        })
    }

    /// Stores the pick, as mihomo's `Set` does before it tests a fallback
    /// member (`fallback.go:139-145`); `settle_selection` tells whether routing
    /// moved once `probe_selection` has run. A fallback member believed dead is
    /// marked under test before it is stored, so routing in between cannot drop
    /// the pick before the test decides.
    pub fn publish_selection(&self, prepared: Prepared) -> Staged {
        let Prepared { target, proxy } = prepared;
        let group = target.name();
        let before = target.now(&dummy_flow(Address::new("", 0), Network::Tcp));
        let store = &self.shared.selections;
        let mut probing = None;
        target.cancel_pending_pick();
        if proxy.is_empty() {
            if matches!(target.policy(), Policy::Select { .. }) {
                store.set(group, "");
            } else {
                store.remove(group);
            }
        } else {
            if matches!(target.policy(), Policy::Fallback)
                && target
                    .members()
                    .find(&proxy)
                    .is_some_and(|node| !node.health().alive_for(target.url()))
            {
                probing = Some(store.probing(group));
            }
            store.set(group, &proxy);
        }
        // A pin moves when a smart group next changes by itself. Woken here, the background refresher still
        // looks again when the caller drops the request before `settle_selection`.
        if target.is_smart() {
            self.shared.request_refresh();
        }
        Staged {
            target,
            proxy,
            before,
            probing,
        }
    }

    /// A fallback member believed dead is tested before traffic is routed to
    /// it. Holds no lock, so a slow probe never delays another change.
    pub async fn probe_selection(&self, staged: &Staged) {
        let target = &staged.target;
        if staged.probing.is_some()
            && let Some(node) = target.members().find(&staged.proxy)
        {
            let (url, expected) = (target.url(), target.expected());
            self.url_test_node(node, url, expected, PROBE_TIMEOUT, History::Configured)
                .await;
        }
    }

    /// Whether routing moved.
    pub fn settle_selection(&self, staged: Staged) -> bool {
        let Staged {
            target,
            before,
            probing,
            ..
        } = staged;
        drop(probing);
        let changed = target.now(&dummy_flow(Address::new("", 0), Network::Tcp)) != before;
        self.refresh_picks();
        changed
    }
}
