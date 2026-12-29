use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::FlowMeta;
use concord_common::sync::lock;
use futures_util::future::{Either, join_all, select};

use super::latency::ranked_delay;
use super::{Actions, Arbitrate, DEFAULT_HALF_LIFE, FlowEnd, FlowTap, Settings, SmartState, Stamp};
use crate::group::{Emptiness, Group, Members, Touch};
use crate::health::{Delays, History, Outcome};
use crate::node::Node;
use crate::outbounds::Outbounds;

#[cfg(test)]
std::thread_local! {
    static TABLE_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SITE_NAME_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CANDIDATES_MID_SCAN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn take_table_builds() -> usize {
    TABLE_BUILDS.with(|builds| builds.replace(0))
}

#[cfg(test)]
pub(crate) fn set_candidates_mid_scan(hook: impl FnOnce() + 'static) {
    CANDIDATES_MID_SCAN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn fire_candidates_mid_scan() {
    let hook = CANDIDATES_MID_SCAN.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[derive(Clone, Copy)]
pub(super) struct Probe {
    ms: Option<u16>,
    base: f64,
    median: f64,
    ambiguous: bool,
}

fn scores(
    members: &Members,
    tolerance: u16,
    delays: impl Fn(usize, &Node) -> Option<Delays>,
) -> Arc<[Probe]> {
    let unique = members.has_unique_names();
    let mut probes: Vec<Probe> = Vec::with_capacity(members.nodes().len());
    for (index, node) in members.nodes().iter().enumerate() {
        let delays = delays(index, node);
        let mut probe = Probe {
            ms: delays.map(|delays| delays.median),
            base: delays.map_or(0.0, |delays| {
                f64::from(ranked_delay(delays, tolerance)) / members.factor(index)
            }),
            median: delays.map_or(0.0, |delays| {
                f64::from(delays.median) / members.factor(index)
            }),
            ambiguous: false,
        };
        if !unique
            && let Some(first) = members
                .index_of(node.name())
                .and_then(|i| probes.get_mut(i))
        {
            first.ambiguous = true;
            probe.ambiguous = true;
        }
        probes.push(probe);
    }
    probes.into()
}

/// Immutable, version-paired view of a smart group's members and pre-divided base scores.
pub(crate) struct CandidateView<'a> {
    members: &'a Members,
    pub(super) base_scores: Arc<[Probe]>,
}

impl<'a> CandidateView<'a> {
    #[cfg(test)]
    pub(crate) fn from_delays(members: &'a Members, delays: &[Option<u16>]) -> CandidateView<'a> {
        let base_scores = scores(members, 0, |i, _| {
            let ms = delays.get(i).copied().flatten()?;
            Some(Delays {
                median: ms,
                low_median: ms,
                third_slowest: ms,
            })
        });
        CandidateView {
            members,
            base_scores,
        }
    }

    pub fn len(&self) -> usize {
        self.members.nodes().len()
    }

    pub fn name(&self, index: usize) -> Option<&'a Arc<str>> {
        self.members.nodes().get(index).map(Node::name)
    }

    pub fn median_score(&self, index: usize) -> Option<f64> {
        let probe = self.base_scores.get(index)?;
        probe.ms.map(|_| probe.median)
    }

    pub fn base_score(&self, index: usize) -> Option<f64> {
        let probe = self.base_scores.get(index)?;
        probe.ms.map(|_| probe.base)
    }

    pub(super) fn probe_ms(&self, index: usize) -> Option<u16> {
        self.base_scores.get(index)?.ms
    }

    pub fn factor(&self, index: usize) -> f64 {
        self.members.factor(index)
    }

    pub fn id(&self) -> u64 {
        self.members.id()
    }

    pub fn learning_id(&self, index: usize) -> Option<u64> {
        (!self.base_scores.get(index)?.ambiguous).then(|| self.id())
    }

    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.members.index_of(name)
    }

    pub(super) fn site_index(&self, node: &Arc<str>, default: Option<usize>) -> Option<usize> {
        // With duplicate names the first occurrence wins even if a later one is the default.
        if let Some(index) = default
            && self.name(index).is_some_and(|name| Arc::ptr_eq(name, node))
            && self.members.has_unique_names()
        {
            return Some(index);
        }
        #[cfg(test)]
        SITE_NAME_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
        self.index_of(node)
    }
}

pub(crate) struct Owner {
    state: Arc<SmartState>,
    table: Mutex<Option<Table>>,
}

/// Each member's pre-divided base score (`median_delay / factor`), valid while no watched member
/// recorded a test result and the member snapshot is the same one.
struct Table {
    epoch: u64,
    members_id: u64,
    base_scores: Arc<[Probe]>,
}

impl Owner {
    pub fn new(
        tolerance: u16,
        max_failed: u32,
        interval: Duration,
        probe_timeout: Duration,
    ) -> Owner {
        Owner {
            state: SmartState::new(Settings {
                tolerance_ms: tolerance,
                max_failed,
                half_life: if interval.is_zero() {
                    DEFAULT_HALF_LIFE
                } else {
                    interval
                },
                probe_timeout,
            }),
            table: Mutex::new(None),
        }
    }

    pub fn state(&self) -> &Arc<SmartState> {
        &self.state
    }

    /// The index in `members` of the node a flow to `host` takes; read-only unless `touch` is `Yes`.
    pub fn pick(
        &self,
        group: &Arc<Group>,
        members: &Arc<Members>,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> usize {
        let candidates = self.candidates(group, members);
        let site = Outbounds::smart_site(flow, host);
        let pin = group.shared().selections.get(group.name());
        let touch = touch == Touch::Yes;
        let (index, actions) = self.state.pick(
            Stamp::now(),
            site.as_deref(),
            &candidates,
            pin.as_deref(),
            touch,
        );
        if touch {
            run(group, actions);
        }
        index
    }

    /// See `SmartState::next_change`; for the member `Group::now` shows.
    pub fn next_change(&self, group: &Group) -> Option<Duration> {
        let members = group.members();
        if members.emptiness() != Emptiness::NotEmpty {
            return None;
        }
        let candidates = self.candidates(group, &members);
        let pin = group.shared().selections.get(group.name());
        self.state
            .next_change(Stamp::now(), &candidates, pin.as_deref())
    }

    /// Every member as the state reads it, recomputed only after a watched test result or a member change.
    pub fn candidates<'a>(&self, group: &Group, members: &'a Arc<Members>) -> CandidateView<'a> {
        let members_id = members.id();
        let mut slot = lock(&self.table);
        let epoch = group.health_watch().epoch();
        if let Some(table) = slot.as_ref()
            && table.epoch == epoch
            && table.members_id == members_id
        {
            return CandidateView {
                members,
                base_scores: Arc::clone(&table.base_scores),
            };
        }
        #[cfg(test)]
        TABLE_BUILDS.with(|builds| builds.set(builds.get() + 1));
        let base_scores = scores(members, self.state.settings.tolerance_ms, |_index, node| {
            let delays = node.health().delays_for(group.url());
            #[cfg(test)]
            if _index == 0 {
                fire_candidates_mid_scan();
            }
            delays
        });
        let stale_members = slot
            .as_ref()
            .is_some_and(|existing| existing.members_id > members_id);
        if !stale_members {
            *slot = Some(Table {
                epoch,
                members_id,
                base_scores: Arc::clone(&base_scores),
            });
        }
        CandidateView {
            members,
            base_scores,
        }
    }
}

/// Whether a test of `node` got an answer the group counts as one.
pub(crate) fn answered(node: &Node, url: &crate::TestUrl, outcome: Outcome) -> bool {
    matches!(outcome, Outcome::Millis(_)) && node.health().alive_for(url)
}

/// `None` when the network changed under the test.
async fn probe(group: &Group, outbounds: &Outbounds, node: &Node) -> Option<bool> {
    let outcome = outbounds
        .url_test_node(
            node,
            group.url(),
            group.expected(),
            group.test_timeout(),
            History::Configured,
        )
        .await?;
    Some(answered(node, group.url(), outcome))
}

/// Carries out what the state asked for. A group whose `Outbounds` is gone does nothing.
pub(crate) fn run(group: &Arc<Group>, actions: Actions) {
    if actions == Actions::default() {
        return;
    }
    let Some(outbounds) = group.shared().outbounds() else {
        return;
    };
    let shared = group.shared();
    if actions.revoke_pin && shared.selections.revoke(group.name()) {
        shared.route.moved();
    }
    if actions.refresh {
        shared.request_refresh();
    }
    if actions.probe_all {
        let group = group.clone();
        let outbounds = outbounds.clone();
        shared.tasks.spawn(async move {
            join_all(group.checks().map(|check| check.check(&outbounds))).await;
        });
    }
    if !actions.probe.is_empty() {
        let group = group.clone();
        let outbounds = outbounds.clone();
        let names = actions.probe;
        shared.tasks.spawn(async move {
            probe_nodes(&group, &outbounds, &names).await;
        });
    }
    if let Some(arbitration) = actions.arbitrate {
        let group = group.clone();
        shared.tasks.spawn(async move {
            arbitrate(&group, &outbounds, arbitration).await;
        });
    }
}

async fn probe_nodes(group: &Arc<Group>, outbounds: &Outbounds, names: &[Arc<str>]) {
    let (Some(owner), members) = (group.smart(), group.members()) else {
        return;
    };
    let network = &group.shared().network;
    let epoch = network.current();
    let nodes: Vec<&Node> = names.iter().filter_map(|name| members.find(name)).collect();
    let answers = join_all(nodes.iter().map(|node| probe(group, outbounds, node))).await;
    let results: Vec<(Arc<str>, bool)> = nodes
        .iter()
        .zip(answers)
        .filter_map(|(node, ok)| Some((node.name().clone(), ok?)))
        .collect();
    group.shared().request_refresh();
    let probed = network.publish_on(epoch, || owner.state.probe_round(Stamp::now(), &results));
    if let Some(actions) = probed {
        run(group, actions);
    }
}

async fn arbitrate(group: &Arc<Group>, outbounds: &Outbounds, arbitration: Arbitrate) {
    let (Some(owner), members) = (group.smart(), group.members()) else {
        return;
    };
    let test = |name: &str| {
        let node = members.find(name);
        async move {
            match node {
                Some(node) => probe(group, outbounds, node).await.unwrap_or(false),
                None => false,
            }
        }
    };
    let witness = arbitration.witness.as_deref().map(test);
    let (suspect_ok, witness_ok) = first_answer(test(&arbitration.suspect), witness).await;
    group.shared().request_refresh();
    run(
        group,
        owner
            .state
            .arbitrated(Stamp::now(), arbitration.token, suspect_ok, witness_ok),
    );
}

/// Runs both tests side by side and stops at the first that passes: one is enough to show the local network
/// works. The one still running is reported as failed, which `SmartState::arbitrated` reads only as "not the
/// answer".
pub(super) async fn first_answer(
    suspect: impl Future<Output = bool>,
    witness: Option<impl Future<Output = bool>>,
) -> (bool, bool) {
    let Some(witness) = witness else {
        return (suspect.await, false);
    };
    let (suspect, witness) = (pin!(suspect), pin!(witness));
    match select(suspect, witness).await {
        Either::Left((true, _)) => (true, false),
        Either::Right((true, _)) => (false, true),
        Either::Left((false, witness)) => (false, witness.await),
        Either::Right((false, suspect)) => (suspect.await, false),
    }
}

/// The taps of every smart group on one chain.
pub struct SmartFlow {
    taps: Vec<(Arc<Group>, FlowTap)>,
}

impl SmartFlow {
    pub(crate) fn new(taps: Vec<(Arc<Group>, FlowTap)>) -> SmartFlow {
        SmartFlow { taps }
    }

    pub(crate) fn dial_succeeded(&self, now: Stamp, elapsed: Duration) {
        for (group, tap) in &self.taps {
            if tap.dial_succeeded(now, elapsed) {
                group.shared().request_refresh();
            }
        }
    }

    pub fn with_tls(mut self, tls: bool) -> Self {
        for (_, tap) in &mut self.taps {
            tap.tls = tls;
        }
        self
    }

    pub fn on_upload(&self) {
        for (_, tap) in &self.taps {
            tap.on_upload();
        }
    }

    pub fn on_download(&self) {
        self.download(FlowTap::on_download);
    }

    /// An attached stack reported bytes without the time they were received.
    pub fn on_reported_download(&self) {
        self.download(FlowTap::on_reported_download);
    }

    fn download(&self, answer: impl Fn(&FlowTap) -> Option<Actions>) {
        for (group, tap) in &self.taps {
            if let Some(actions) = answer(tap) {
                run(group, actions);
            }
        }
    }

    pub fn finish(self, end: FlowEnd) {
        for (group, tap) in self.taps {
            run(&group, tap.finish(end));
        }
    }
}

#[cfg(test)]
mod fixtures {
    use super::{CandidateView, scores};
    use crate::group::Members;

    impl<'a> CandidateView<'a> {
        pub(crate) fn from_health_within(
            members: &'a Members,
            health: &[crate::health::NodeHealth],
            url: &crate::TestUrl,
            tolerance: u16,
        ) -> CandidateView<'a> {
            let base_scores = scores(members, tolerance, |index, _| {
                health.get(index)?.delays_for(url)
            });
            CandidateView {
                members,
                base_scores,
            }
        }
    }
}
