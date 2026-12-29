use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{Change, Origin};
use concord_group::{
    DelayTarget, DelayTest, NodeStateView, NodeView, ProxyView, ProxyViews, SelectError,
    SelectionStore, StatusRanges, TestUrl,
};
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::{Engine, NOT_INITIALIZED, selected_file};
use crate::error::Failure;
use crate::ops;
use crate::views::Selected;
use std::sync::atomic::Ordering;

const DEFAULT_DELAY_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a pick did not take effect.
#[derive(Debug)]
pub enum SelectFailure {
    Refused(SelectError),
    /// It could not be saved with the config in force, so it is not in force either.
    Unsaved(Failure),
}

impl From<SelectError> for SelectFailure {
    fn from(err: SelectError) -> Self {
        SelectFailure::Refused(err)
    }
}

impl From<Failure> for SelectFailure {
    fn from(failure: Failure) -> Self {
        SelectFailure::Unsaved(failure)
    }
}

/// A pick in force, with what is left of it to do outside the locks.
struct Committed {
    outbounds: Arc<concord_group::Outbounds>,
    staged: concord_group::Staged,
    file: Option<Arc<concord_platform::StringMapFile>>,
    made: u64,
}

impl Engine {
    pub fn selections(&self) -> BTreeMap<String, String> {
        self.outbounds()
            .map(|outbounds| outbounds.selections().into_iter().collect())
            .unwrap_or_default()
    }

    pub fn node_states(&self, names: Option<&[String]>) -> Vec<NodeStateView> {
        self.outbounds()
            .map(|outbounds| outbounds.node_states(names))
            .unwrap_or_default()
    }

    pub fn proxy_views(&self) -> ProxyViews {
        self.outbounds()
            .map(|outbounds| outbounds.views())
            .unwrap_or_default()
    }

    pub async fn select(
        self: &Arc<Self>,
        group: &str,
        proxy: &str,
    ) -> Result<Selected, SelectFailure> {
        self.select_as(Origin::Host, group, proxy).await
    }

    /// Under a host, the pick is saved with the config it was made on before it is in force,
    /// whichever caller made it; a core that owns its profile keeps it in its selection file.
    pub async fn select_as(
        self: &Arc<Self>,
        origin: Origin,
        group: &str,
        proxy: &str,
    ) -> Result<Selected, SelectFailure> {
        let engine = Arc::clone(self);
        let (group, proxy) = (group.to_owned(), proxy.to_owned());
        // Saved and put in force by a task that outlives its caller, so no pick is saved
        // without being in force.
        let committed = self
            .hand_over(async move { Ok(engine.commit_selection(origin, &group, &proxy).await) })
            .await??;
        let Committed {
            outbounds,
            staged,
            file,
            made,
        } = committed;
        tokio::join!(
            outbounds.probe_selection(&staged),
            selected_file::flush(file)
        );
        let changed = outbounds.settle_selection(staged);
        Ok(Selected { changed, seq: made })
    }

    /// Checks the pick against the groups in force, saves it over the target the config in force
    /// was accepted as, and puts it in force; the target's lock is held throughout, so an apply
    /// does not replace either between the check and the publish. A pick takes no other lock an
    /// apply holds while it prepares, so it is answered while an apply is still applying.
    async fn commit_selection(
        &self,
        origin: Origin,
        group: &str,
        proxy: &str,
    ) -> Result<Committed, SelectFailure> {
        let mut accepted = match self.profile_controller.load(Ordering::Relaxed) {
            true => None,
            false => Some(self.accepted.lock().await),
        };
        let outbounds = self.outbounds().ok_or(SelectError::NoGroup)?;
        let prepared = outbounds.prepare_selection(group, proxy)?;
        if let Some(target) = accepted.as_deref_mut().and_then(Option::as_mut) {
            let mut header = target.header.clone();
            if proxy.is_empty() {
                header.selection.remove(group);
            } else {
                header.selection.insert(group.to_owned(), proxy.to_owned());
            }
            target.commit(header).await?;
        }
        let mut seq = self.intent.lock().await;
        let before = outbounds.selection(group);
        let staged = outbounds.publish_selection(prepared);
        let after = outbounds.selection(group);
        if after != before {
            let group = group.to_string();
            self.publish_change(
                &mut seq,
                origin,
                Change::Selected {
                    group,
                    proxy: after,
                },
            );
        }
        let file = self.selected_file.record(group, proxy);
        Ok(Committed {
            outbounds,
            staged,
            file,
            made: *seq,
        })
    }

    pub async fn proxy_definition(&self, name: String) -> Result<Option<Value>, Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        if let Some(outbounds) = self.outbounds()
            && let Some(definition) = outbounds.definition(&name).await
        {
            return Ok(definition.ok().map(Value::Object));
        }
        if !self.profile_controller.load(Ordering::Relaxed) {
            let Some(target) = self.accepted.lock().await.clone() else {
                return Ok(None);
            };
            return ops::on_parse_stack(move || target.proxy_named(&name))
                .await?
                .map(|mapping| mapping.map(Value::Object));
        }
        let path = home.join("config.yaml");
        ops::on_parse_stack(move || ops::configured_proxy(&home, &path, &name))
            .await?
            .map(|mapping| mapping.map(Value::Object))
    }

    pub fn provider_members(&self, provider: &str) -> Vec<(NodeView, NodeStateView)> {
        self.outbounds()
            .map(|outbounds| outbounds.provider_members(provider))
            .unwrap_or_default()
    }

    pub fn profile_members(&self) -> Vec<(ProxyView, NodeStateView)> {
        self.outbounds()
            .map(|outbounds| outbounds.profile_members())
            .unwrap_or_default()
    }

    pub fn profile_target(&self, name: &str) -> Option<DelayTarget> {
        self.outbounds()?.profile_target(name)
    }

    pub fn group_targets(&self, group: &str) -> Vec<(String, DelayTarget)> {
        self.outbounds()
            .map(|outbounds| outbounds.group_targets(group))
            .unwrap_or_default()
    }

    pub fn prepare_delay(&self, url: &str, expected: StatusRanges, timeout_ms: u64) -> DelayTest {
        let url = TestUrl::new(url)
            .unwrap_or_else(|| self.shared.options.current.load().default_test_url());
        let timeout = match timeout_ms {
            0 => DEFAULT_DELAY_TIMEOUT,
            millis => Duration::from_millis(millis),
        };
        DelayTest::new(self.outbounds(), url, expected, timeout)
    }
}

/// A manual change may already have superseded a core-originated pick while its notification waited.
/// What `outbounds` made after another config was installed is not reported: `stop` is cancelled
/// only once the saver has been handed over, so it no longer says which config is in force.
pub(super) async fn report_selection_changes(
    selections: Arc<SelectionStore>,
    outbounds: Arc<concord_group::Outbounds>,
    tunnel: concord_tunnel::Tunnel,
    intent: Arc<Mutex<u64>>,
    ordered_events: super::events::OrderedEvents,
    stop: CancellationToken,
) {
    loop {
        let changes = tokio::select! {
            () = stop.cancelled() => return,
            changes = selections.take_changes() => changes,
        };
        let mut seq = intent.lock().await;
        if !tunnel
            .runtime()
            .is_some_and(|installed| Arc::ptr_eq(&installed.outbounds, &outbounds))
        {
            return;
        }
        for (group, pick) in changes {
            if selections.get(&group) == pick {
                let change = Change::Selected {
                    group: group.to_string(),
                    proxy: pick.as_deref().unwrap_or_default().to_owned(),
                };
                ordered_events.enqueue_state(&mut seq, Origin::Core, change);
            }
        }
    }
}
