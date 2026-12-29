use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::sync::lock;
use concord_config::filter::{Matcher, compile_pattern};
use tokio::sync::Notify;
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tokio_util::sync::CancellationToken;

use crate::TestUrl;
use crate::health::StatusRanges;
use crate::node::{Item, Node};
use crate::outbounds::Outbounds;
use crate::provider::ProxyProvider;

const SHARE_ROUND: Duration = Duration::from_secs(1);

/// One URL a schedule tests, and the filter segments registered on it, each with what it
/// compiled to.
#[derive(Clone)]
pub(crate) struct PlanRow {
    pub url: TestUrl,
    pub expected: StatusRanges,
    filters: Vec<(String, Option<Matcher>)>,
}

impl PlanRow {
    /// No segment tests every node; segments that all failed to compile test none.
    pub fn matches(&self, name: &str) -> bool {
        let mut compiled = self
            .filters
            .iter()
            .filter_map(|(_, matcher)| matcher.as_ref());
        self.filters.is_empty() || compiled.any(|matcher| matcher.is_match(name))
    }
}

pub(crate) enum Source {
    Static {
        /// Shared with the group's members when the two list the same nodes.
        nodes: Arc<[Node]>,
        /// The identities of `nodes`, in order of value.
        own: Box<[usize]>,
    },
    Provider(Weak<ProxyProvider>),
}

/// Distinct for every live node.
fn identity(node: &Node) -> usize {
    match node {
        Node::Leaf(leaf) => Arc::as_ptr(leaf).addr(),
        Node::Group(group) => Arc::as_ptr(group).addr(),
    }
}

impl Source {
    pub(crate) fn static_nodes(nodes: Vec<Node>) -> Self {
        let mut own: Box<[usize]> = nodes.iter().map(identity).collect();
        own.sort_unstable();
        Source::Static {
            nodes: nodes.into(),
            own,
        }
    }
}

#[derive(Default)]
struct Memo {
    version: u32,
    network: u64,
    at: Option<Instant>,
}

/// One health-check schedule: the nodes it tests, the URLs, and how often.
pub struct Check {
    source: Source,
    main: Option<Arc<PlanRow>>,
    timeout: Option<Duration>,
    interval: AtomicU64,
    lazy: bool,
    extras: Mutex<Vec<Arc<PlanRow>>>,
    base: Instant,
    last_touch: AtomicU64,
    kick: Notify,
    round: tokio::sync::Mutex<Memo>,
}

pub struct CheckParams {
    pub url: Option<TestUrl>,
    pub timeout_ms: u32,
    pub interval_secs: u32,
    pub lazy: bool,
    pub expected: StatusRanges,
}

impl Check {
    pub(crate) fn new(params: CheckParams, source: Source) -> Arc<Check> {
        let main = params.url.map(|url| {
            Arc::new(PlanRow {
                url,
                expected: params.expected,
                filters: Vec::new(),
            })
        });
        let no_url = main.is_none();
        Arc::new(Check {
            source,
            main,
            timeout: (params.timeout_ms > 0)
                .then(|| Duration::from_millis(u64::from(params.timeout_ms))),
            interval: AtomicU64::new(if no_url {
                0
            } else {
                u64::from(params.interval_secs)
            }),
            lazy: params.lazy,
            extras: Mutex::new(Vec::new()),
            base: Instant::now(),
            last_touch: AtomicU64::new(0),
            kick: Notify::new(),
            round: tokio::sync::Mutex::new(Memo::default()),
        })
    }

    pub fn url(&self) -> Option<&TestUrl> {
        self.main.as_ref().map(|row| &row.url)
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval.load(Ordering::Relaxed))
    }

    pub(crate) fn period(&self) -> Option<Duration> {
        let interval = self.interval();
        (!interval.is_zero()).then_some(interval)
    }

    pub fn touch(&self) {
        let millis = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        self.last_touch.store(millis + 1, Ordering::Relaxed);
    }

    pub(crate) fn kick(&self) {
        self.kick.notify_one();
    }

    fn skip_for_laziness(&self) -> bool {
        if !self.lazy {
            return false;
        }
        match self.last_touch.load(Ordering::Relaxed) {
            0 => true,
            stamp => {
                let touched = self.base + Duration::from_millis(stamp - 1);
                Instant::now().saturating_duration_since(touched) >= self.interval()
            }
        }
    }

    /// A group using a provider asks for its own URL to be tested too. A
    /// provider without a schedule of its own adopts the group's interval.
    pub(crate) fn register_extra(
        &self,
        url: &TestUrl,
        expected: &StatusRanges,
        filter: &str,
        interval_secs: u32,
    ) {
        if self.url() == Some(url) {
            return;
        }
        let _ = self.interval.compare_exchange(
            0,
            u64::from(interval_secs),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        let mut extras = lock(&self.extras);
        let position = match extras.iter().position(|extra| &extra.url == url) {
            Some(position) => position,
            None => {
                extras.push(Arc::new(PlanRow {
                    url: url.clone(),
                    expected: expected.clone(),
                    filters: Vec::new(),
                }));
                extras.len() - 1
            }
        };
        if let Some(extra) = extras.get_mut(position).map(Arc::make_mut) {
            for part in filter.trim().split('`').map(str::trim) {
                if !part.is_empty() && !extra.filters.iter().any(|(known, _)| known == part) {
                    let compiled = compile_pattern(part, false).ok();
                    extra.filters.push((part.to_string(), compiled));
                }
            }
        }
    }

    pub(crate) fn row(&self, url: &TestUrl) -> Option<Arc<PlanRow>> {
        self.main
            .iter()
            .find(|row| &row.url == url)
            .cloned()
            .or_else(|| {
                lock(&self.extras)
                    .iter()
                    .find(|row| &row.url == url)
                    .cloned()
            })
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    pub fn version(&self) -> u32 {
        match &self.source {
            Source::Static { .. } => 0,
            Source::Provider(provider) => provider.upgrade().map_or(0, |p| p.version()),
        }
    }

    pub fn nodes(&self) -> (u32, Vec<Node>) {
        match &self.source {
            Source::Static { nodes, .. } => (0, nodes.to_vec()),
            Source::Provider(provider) => match provider.upgrade() {
                Some(provider) => {
                    let snapshot = provider.nodes();
                    let nodes = snapshot
                        .items()
                        .iter()
                        .filter_map(|item| match item {
                            Item::Live(node) => Some(node.clone()),
                            Item::Ghost(_) => None,
                        })
                        .collect();
                    (snapshot.version(), nodes)
                }
                None => (0, Vec::new()),
            },
        }
    }

    pub(crate) fn static_list(&self) -> Option<&Arc<[Node]>> {
        match &self.source {
            Source::Static { nodes, .. } => Some(nodes),
            Source::Provider(_) => None,
        }
    }

    /// Whether this schedule tests `node` itself, not merely one of its name.
    pub(crate) fn covers(&self, node: &Node) -> bool {
        match (&self.source, node) {
            (Source::Static { own, .. }, node) => own.binary_search(&identity(node)).is_ok(),
            (Source::Provider(provider), Node::Leaf(leaf)) => provider.upgrade().is_some_and(|p| {
                let nodes = p.nodes();
                nodes
                    .get(leaf.name())
                    .is_some_and(|own| Arc::ptr_eq(own, leaf))
            }),
            (Source::Provider(_), Node::Group(_)) => false,
        }
    }

    pub(crate) fn plan(&self) -> Vec<Arc<PlanRow>> {
        self.main
            .iter()
            .chain(lock(&self.extras).iter())
            .cloned()
            .collect()
    }

    /// Callers arriving while a round runs wait for it and share its result,
    /// and one arriving within a second of its end reuses it; a round that
    /// started before the nodes were replaced does not count.
    pub async fn check(&self, owner: &Outbounds) {
        loop {
            let (version, nodes) = self.nodes();
            if nodes.is_empty() {
                return;
            }
            {
                let mut memo = self.round.lock().await;
                let current = self.version();
                let network = owner.shared.network.current();
                let fresh = memo.at.is_some_and(|at| {
                    at.elapsed() < SHARE_ROUND && memo.version == current && memo.network == network
                });
                if !fresh {
                    let (version, nodes) = self.nodes();
                    memo.network = owner.run_round(self, version, nodes).await;
                    memo.version = version;
                    memo.at = Some(Instant::now());
                }
            }
            if self.version() == version {
                return;
            }
        }
    }
}

pub(crate) async fn process(
    check: Arc<Check>,
    owner: Weak<Outbounds>,
    stop: CancellationToken,
    period: Duration,
) {
    let mut ticker = interval_at(Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut first = true;
    loop {
        if !first {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = ticker.tick() => {
                    if check.skip_for_laziness() {
                        continue;
                    }
                }
                _ = check.kick.notified() => {}
            }
        }
        first = false;
        let Some(outbounds) = owner.upgrade() else {
            return;
        };
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = check.check(&outbounds) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::tests::key;

    fn test_check() -> Arc<Check> {
        Check::new(
            CheckParams {
                url: Some(key("http://default.test/")),
                timeout_ms: 1000,
                interval_secs: 60,
                lazy: true,
                expected: StatusRanges::default(),
            },
            Source::static_nodes(Vec::new()),
        )
    }

    fn plan_matches(check: &Check, url: &TestUrl, name: &str) -> bool {
        let row = check.plan().into_iter().find(|row| &row.url == url);
        row.expect("registered url").matches(name)
    }

    #[test]
    fn a_check_covers_its_own_nodes_in_whatever_order_it_was_given() {
        let leaf = |name: &str| {
            let behavior = Arc::new(crate::tests::Behavior::default());
            let outbound = crate::tests::FakeNode::outbound(
                name,
                concord_common::OutboundKind::Direct,
                true,
                behavior,
            );
            Node::Leaf(crate::node::Leaf::new(outbound, None))
        };
        let mut nodes: Vec<Node> = (0..64).map(|at| leaf(&at.to_string())).collect();
        nodes.sort_by_key(|node| std::cmp::Reverse(identity(node)));
        let mut check = test_check();
        Arc::get_mut(&mut check).expect("just made").source = Source::static_nodes(nodes.clone());
        for node in &nodes {
            assert!(check.covers(node), "{}", node.name());
        }
        assert!(!check.covers(&leaf("0")), "a namesake is another node");
    }

    #[test]
    fn extra_filters_isolate_inline_flags_and_invalid_patterns() {
        let check = test_check();
        let expected = StatusRanges::default();
        let flags = key("http://flags.test/");
        check.register_extra(&flags, &expected, "(?i)hk", 60);
        check.register_extra(&flags, &expected, "JP", 60);
        assert!(plan_matches(&check, &flags, "HK-1"));
        assert!(plan_matches(&check, &flags, "hk-1"));
        assert!(plan_matches(&check, &flags, "JP-1"));
        assert!(
            !plan_matches(&check, &flags, "jp-1"),
            "inline (?i) from one group must not leak into another group's filter"
        );

        let mixed = key("http://bad.test/");
        check.register_extra(&mixed, &expected, "hk", 60);
        check.register_extra(&mixed, &expected, "(invalid", 60);
        assert!(plan_matches(&check, &mixed, "hk-1"));
        assert!(
            !plan_matches(&check, &mixed, "us-1"),
            "an invalid regex must not discard valid filters or widen to all proxies"
        );

        let invalid = key("http://onlybad.test/");
        check.register_extra(&invalid, &expected, "(bad", 60);
        assert!(
            !plan_matches(&check, &invalid, "any"),
            "a solely invalid filter must not silently match every proxy"
        );
    }
}
