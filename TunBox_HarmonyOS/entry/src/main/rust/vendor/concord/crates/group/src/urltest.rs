use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ::http::Method;
use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{CoreEvent, DelayResult, DialCx, Initiator, Network};
use concord_download::http::{self, Target, TlsSettings};
use futures_util::stream::{self, StreamExt};
use tokio::time::Instant;

use crate::TestUrl;
use crate::check::{Check, PlanRow};
use crate::group::Touch;
use crate::health::{History, Outcome, ProbeResult, StatusRanges};
use crate::node::Node;
use crate::outbounds::{Outbounds, Resolved, dummy_flow};
use crate::smart::answered;

const ROUND_CONCURRENCY: usize = 10;
const HEAD_LIMIT: usize = 10 << 20;

/// What Go's http.Client adds to a HEAD request on its own.
fn head_headers() -> [(String, String); 1] {
    [("user-agent".into(), "Go-http-client/1.1".into())]
}

/// Which node a delay test is of, and whose deadline it runs under.
pub enum DelayTarget {
    /// What a rule reaches by the name, under the config's timeout for the URL.
    Named,
    /// What a rule reaches by the name, under the caller's timeout.
    Direct,
    /// This node, under the caller's timeout.
    Exact(Node),
    /// This group member, under the config's timeout for the URL.
    Member(Node),
}

pub struct DelayTest {
    outbounds: Option<Arc<Outbounds>>,
    rows: Vec<(Arc<Check>, Arc<PlanRow>)>,
    url: TestUrl,
    expected: StatusRanges,
    timeout: Duration,
}

impl DelayTest {
    pub fn new(
        outbounds: Option<Arc<Outbounds>>,
        url: TestUrl,
        expected: StatusRanges,
        timeout: Duration,
    ) -> Self {
        let rows = outbounds
            .iter()
            .flat_map(|outbounds| outbounds.checks())
            .filter_map(|check| check.row(&url).map(|row| (check.clone(), row)))
            .collect();
        Self {
            outbounds,
            rows,
            url,
            expected,
            timeout,
        }
    }

    pub async fn run(&self, target: &DelayTarget, name: &str) -> DelayResult {
        let mut result = DelayResult {
            url: self.url.to_string(),
            name: name.to_string(),
            value: Outcome::Failed.value(),
        };
        let Some(outbounds) = &self.outbounds else {
            return result;
        };
        let node = match target {
            DelayTarget::Named | DelayTarget::Direct => outbounds.node(name),
            DelayTarget::Exact(node) | DelayTarget::Member(node) => Some(node.clone()),
        };
        let Some(node) = node else {
            outbounds.report_missing(name);
            return result;
        };
        let under_config = matches!(target, DelayTarget::Named | DelayTarget::Member(_));
        let (mut history, mut configured) = (History::Manual, None);
        for (check, row) in &self.rows {
            if check.covers(&node) {
                if row.matches(node.name()) {
                    history = History::Configured;
                }
                // The longest wins, so no scheduled check passes a node the manual test fails.
                if under_config {
                    configured = configured.max(check.timeout());
                }
            }
        }
        let epoch = outbounds.shared.network.current();
        let outcome = outbounds
            .url_test_node(
                &node,
                &self.url,
                &self.expected,
                configured.unwrap_or(self.timeout),
                history,
            )
            .await;
        if let Some(outcome) = outcome {
            let answer = answered(&node, &self.url, outcome);
            outbounds.feed_smart(&self.url, &[(&node, answer)], epoch);
            outbounds.shared.request_refresh();
            result.value = outcome.value();
        }
        result
    }
}

impl Outbounds {
    /// `None` when the network changed under the test: its result describes the network left
    /// behind, so it is neither recorded nor announced.
    pub(crate) async fn url_test_node(
        &self,
        node: &Node,
        url: &TestUrl,
        expected: &StatusRanges,
        timeout: Duration,
        history: History,
    ) -> Option<Outcome> {
        let epoch = self.shared.network.current();
        let deadline = Instant::now() + timeout;
        let probe = self.probe(node, url, expected, deadline);
        let (record, outcome) = match tokio::time::timeout_at(deadline, probe).await {
            Ok(Ok((delay, matched))) => (
                ProbeResult::Completed { delay, matched },
                Outcome::Millis(delay),
            ),
            Ok(Err(_)) if Instant::now() < deadline => (ProbeResult::Failed, Outcome::Failed),
            Ok(Err(_)) | Err(_) => (ProbeResult::Failed, Outcome::TimedOut),
        };
        let events = &self.shared.events;
        let event = events.enabled().then(|| {
            CoreEvent::Delay(DelayResult {
                url: url.to_string(),
                name: node.name().to_string(),
                value: outcome.value(),
            })
        });
        let notify = self.shared.network.publish_on(epoch, || {
            node.health().record(history, url, record);
            event.map(|event| events.enqueue(event))
        })?;
        if let Some(notify) = notify {
            notify();
        }
        Some(outcome)
    }

    async fn probe(
        &self,
        node: &Node,
        url: &str,
        expected: &StatusRanges,
        deadline: Instant,
    ) -> Result<(u16, bool), String> {
        let target = Target::parse(url).map_err(|err| err.to_string())?;
        let unified = self.shared.defaults.unified_delay();
        let mut started = Instant::now();
        let dst = target.address();
        let flow = dummy_flow(dst.clone(), Network::Tcp);
        let (leaf, chain) = match self.walk(node.clone(), &flow, dst.domain(), Touch::Yes) {
            Resolved::Route { leaf, chain, .. } => (leaf, chain),
            Resolved::Rematch(leaf) => {
                let chain = vec![leaf.info().name.clone()].into();
                (leaf, chain)
            }
            Resolved::Pass | Resolved::PassRule => return Err("PASS cannot be tested".into()),
            Resolved::Rejected(reason) => return Err(reason.to_string()),
            Resolved::Unknown => return Err("proxy not found".into()),
        };
        let env = self.env();
        let cx = DialCx::new(&env, Initiator::Other, Some(deadline));
        let kind = leaf.info().kind;
        let io = match leaf.connect(&cx, &dst).await {
            Ok(io) => self.watch_first_write(&chain, kind, io),
            Err(err) => {
                self.note_dial_failed(&chain, kind, Network::Tcp, &err);
                return Err(err.to_string());
            }
        };
        let settings = TlsSettings {
            trust: self.shared.trust.clone(),
            skip_cert_verify: false,
        };
        let mut connection = http::connect(io, &target, &settings, &self.shared.tasks)
            .await
            .map_err(|err| err.to_string())?;
        let first = connection
            .send(
                Method::HEAD,
                &head_headers(),
                Bytes::new(),
                HEAD_LIMIT as u64,
            )
            .await
            .map_err(|err| err.to_string())?;
        let mut status = first.status;
        if unified {
            let second = Instant::now();
            match connection
                .send(
                    Method::HEAD,
                    &head_headers(),
                    Bytes::new(),
                    HEAD_LIMIT as u64,
                )
                .await
            {
                Ok(response) => {
                    status = response.status;
                    started = second;
                }
                Err(err) if url.starts_with("http://") => {
                    tracing::warn!(
                        "{} failed to get the second response from {url}: {err}; HTTPS is more reliable for health checks",
                        node.name()
                    );
                }
                Err(_) => {}
            }
        }
        let millis = started.elapsed().as_millis().min(u128::from(u16::MAX));
        let delay = u16::try_from(millis).unwrap_or(u16::MAX).max(1);
        Ok((delay, expected.accepts(status)))
    }

    pub fn provider_target(&self, provider: &str, name: &str) -> Option<DelayTarget> {
        let leaf = self.provider_leaf(provider, name)?;
        Some(DelayTarget::Exact(Node::Leaf(leaf)))
    }

    pub fn profile_target(&self, name: &str) -> Option<DelayTarget> {
        self.profile_node(name).map(DelayTarget::Exact)
    }

    /// Every node the group lists, each under its name; namesakes are tested each.
    pub fn group_targets(&self, group: &str) -> Vec<(String, DelayTarget)> {
        let Some(group) = self.group(group) else {
            return Vec::new();
        };
        let members = group.members();
        let targets = group.listed(&members);
        targets
            .iter()
            .cloned()
            .map(|node| (node.name().to_string(), DelayTarget::Member(node)))
            .collect()
    }

    /// Every node of the profile misses when the apply fell back to another config, so one
    /// line per applied config names it.
    fn report_missing(&self, name: &str) {
        if self.shared.missing_reported.swap(true, Ordering::Relaxed) {
            return;
        }
        tracing::error!("delay test: {name:?} is not part of the applied config");
    }

    /// Returns the network epoch the round ran on.
    pub(crate) async fn run_round(&self, check: &Check, version: u32, nodes: Vec<Node>) -> u64 {
        let timeout = check
            .timeout()
            .unwrap_or_else(|| self.shared.default_timeout());
        let epoch = self.shared.network.current();
        for row in check.plan() {
            let (url, expected) = (&row.url, &row.expected);
            let selected = nodes.iter().filter(|node| row.matches(node.name()));
            let results = Mutex::new(Vec::new());
            stream::iter(selected)
                .for_each_concurrent(ROUND_CONCURRENCY, |node| {
                    let results = &results;
                    async move {
                        if check.version() == version {
                            let outcome = self
                                .url_test_node(node, url, expected, timeout, History::Configured)
                                .await;
                            if let Some(outcome) = outcome {
                                lock(results).push((node, answered(node, url, outcome)));
                            }
                        }
                    }
                })
                .await;
            let results = results.into_inner().unwrap_or_else(PoisonError::into_inner);
            self.feed_smart(url, &results, epoch);
        }
        self.shared.request_refresh();
        epoch
    }
}
