//! The tunnel's side of smart groups: dial reports, the flow tap and the redial.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use concord_common::{Address, BoxStream, Network, OutboundKind};
use concord_group::{FlowEnd, Outbounds, Resolved, SmartFlow};
use concord_net::{Direction, Meter, RelayEnd, RelayOutcome};
use concord_platform::is_local_exhaustion;
use tokio::time::{Instant, timeout_at};

use crate::dns_upstream::Upstream;
use crate::flow::FlowState;
use crate::route::Decision;
use crate::runtime::{Inner, Runtime};
use crate::table::Tracked;
use crate::tcp::{DIAL_TIMEOUT, Dialed, FailedDial, dial_once};

/// The first attempt plus at most four more.
const MAX_ATTEMPTS: usize = 5;
const TLS_RECORD: u8 = 0x16;

pub(crate) struct SmartMeter<'a> {
    pub tracked: &'a Arc<Tracked>,
    pub flow: &'a SmartFlow,
}

impl Meter for SmartMeter<'_> {
    fn on_upload(&self, bytes: u64) {
        self.tracked.uploaded(bytes);
        self.flow.on_upload();
    }

    fn on_download(&self, bytes: u64) {
        self.tracked.downloaded(bytes);
        self.flow.on_download();
    }

    fn on_reported_download(&self, bytes: u64) {
        self.tracked.downloaded(bytes);
        self.flow.on_reported_download();
    }
}

pub(crate) fn flow_end(outcome: &RelayOutcome, started: SystemTime) -> FlowEnd {
    let remote_failed = match &outcome.end {
        RelayEnd::SecondFailed(err) => !is_local_exhaustion(err),
        _ => false,
    };
    FlowEnd {
        download: outcome.download,
        remote_first: outcome
            .first_finished
            .map(|direction| direction == Direction::Download),
        cancelled: matches!(outcome.end, RelayEnd::Cancelled),
        remote_failed: remote_failed.then(|| started.elapsed().unwrap_or_default()),
    }
}

pub(crate) fn classify(tap: SmartFlow, head: &[u8]) -> SmartFlow {
    tap.with_tls(head.first() == Some(&TLS_RECORD))
}

fn attempt_deadline(started: Instant, overall: Instant, budget: Option<Duration>) -> Instant {
    match budget {
        Some(budget) => overall.min(started + budget),
        None => overall,
    }
}

/// An attempt that only ran out of its own shortened budget says "slower than usual", not "broken".
fn budget_ran_out(err: &io::Error, deadline: Instant, overall: Instant, now: Instant) -> bool {
    err.kind() == io::ErrorKind::TimedOut && deadline < overall && now >= deadline
}

/// What a dial's failure is judged against, read as the dial begins.
#[derive(Clone, Copy)]
pub(crate) struct Before {
    epoch: u64,
    proxied: u64,
}

impl Before {
    pub fn now(inner: &Inner, outbounds: &Outbounds) -> Self {
        #[cfg(test)]
        tests::BEFORE_READS.with(|reads| reads.set(reads.get() + 1));
        Before {
            epoch: outbounds.network_epoch(),
            proxied: inner.table.total(true).1,
        }
    }

    fn corroborated(self, inner: &Inner) -> bool {
        inner.table.total(true).1 > self.proxied
    }

    pub fn report_to_smart(
        self,
        inner: &Inner,
        outbounds: &Outbounds,
        chain: &[Arc<str>],
        err: &io::Error,
        elapsed: Duration,
    ) {
        outbounds.smart_dial_failed(
            self.epoch,
            chain,
            None,
            err,
            elapsed,
            self.corroborated(inner),
        );
    }
}

struct Attempt<'a> {
    inner: &'a Inner,
    runtime: &'a Runtime,
    site: Option<&'a str>,
}

/// An attempt cut short by its own budget, held until the flow's later attempts say what it meant.
struct Slow {
    chain: Box<[Arc<str>]>,
    kind: OutboundKind,
    elapsed: Duration,
    before: Before,
}

impl Attempt<'_> {
    fn connected(
        &self,
        remote: BoxStream,
        decision: Decision,
        tap: Option<SmartFlow>,
        elapsed: Duration,
    ) -> Dialed {
        let outbounds = &self.runtime.outbounds;
        let tap = tap.filter(|_| decision.smart);
        outbounds.smart_dial_succeeded(&decision.chain, tap.as_ref(), elapsed);
        let kind = decision.leaf.info().kind;
        let remote = outbounds.watch_first_write(&decision.chain, kind, remote);
        (remote, decision, tap)
    }

    fn report_failure(
        &self,
        decision: &Decision,
        err: &io::Error,
        elapsed: Duration,
        before: Before,
    ) {
        self.report(
            &decision.chain,
            decision.leaf.info().kind,
            err,
            elapsed,
            before,
            before.corroborated(self.inner),
        );
    }

    fn report(
        &self,
        chain: &[Arc<str>],
        kind: OutboundKind,
        err: &io::Error,
        elapsed: Duration,
        before: Before,
        corroborated: bool,
    ) {
        let outbounds = &self.runtime.outbounds;
        outbounds.smart_dial_failed(before.epoch, chain, self.site, err, elapsed, corroborated);
        outbounds.note_dial_failed(chain, kind, Network::Tcp, err);
    }

    /// A node that let its budget run out while another member then connected did not answer a network
    /// that works: a corroborated failure. When nothing connected, each stands on its own evidence.
    fn settle(&self, slow: Vec<Slow>, connected: bool) {
        let err = io::Error::from(io::ErrorKind::TimedOut);
        for held in slow {
            let corroborated = connected || held.before.corroborated(self.inner);
            self.report(
                &held.chain,
                held.kind,
                &err,
                held.elapsed,
                held.before,
                corroborated,
            );
        }
    }
}

/// Dials a flow whose chain has a smart group, redialling the group's next member after a
/// node-level failure within the same overall time.
pub(crate) async fn dial(
    inner: &Inner,
    runtime: &Runtime,
    flow: &mut FlowState,
    mut decision: Decision,
    mut dst: Address,
    mut upstream: Option<Upstream<'_>>,
) -> Result<Dialed, FailedDial> {
    let site = Outbounds::smart_site(&flow.meta, flow.host.as_deref());
    let overall = Instant::now() + DIAL_TIMEOUT;
    let mut tried: Vec<_> = runtime
        .outbounds
        .smart_member(&decision.chain)
        .into_iter()
        .collect();
    let mut slow = Vec::new();
    loop {
        let tap = site
            .as_ref()
            .and_then(|site| runtime.outbounds.smart_flow(&decision.chain, site));
        let started = Instant::now();
        let budget = if tried.len() < MAX_ATTEMPTS {
            runtime.outbounds.smart_attempt_budget(
                &decision.chain,
                &flow.meta,
                flow.host.as_deref(),
                &tried,
            )
        } else {
            None
        };
        let deadline = attempt_deadline(started, overall, budget);
        let mut before = None;
        let outcome = async {
            if tried.len() > 1
                && let Some(dns) = &mut upstream
            {
                dst = match dns.aim(runtime, flow, &decision) {
                    Some(target) => target,
                    None => timeout_at(deadline, dns.lookup.lookup(&flow.meta.dst)).await??,
                };
            }
            before = Some(Before::now(inner, &runtime.outbounds));
            dial_once(runtime, flow, &mut decision, &dst, deadline).await
        }
        .await;
        let elapsed = started.elapsed();
        let attempt = Attempt {
            inner,
            runtime,
            site: site.as_deref(),
        };
        let err = match outcome {
            Ok(remote) => {
                attempt.settle(slow, true);
                return Ok(attempt.connected(remote, decision, tap, elapsed));
            }
            Err(err) => err,
        };

        let now = Instant::now();
        let can_retry =
            tried.len() < MAX_ATTEMPTS && now < overall && Outbounds::smart_retryable(&err);
        let mut quiet = None;
        if let Some(before) = before {
            if can_retry && budget_ran_out(&err, deadline, overall, now) {
                quiet = Some(before);
            } else {
                attempt.report_failure(&decision, &err, elapsed, before);
            }
        }
        let next = if can_retry {
            runtime
                .outbounds
                .smart_retry(&decision.chain, &flow.meta, flow.host.as_deref(), &tried)
        } else {
            None
        };
        let Some((
            Resolved::Route {
                leaf,
                chain,
                provider_chain,
                exit_group,
                ..
            },
            member,
        )) = next
        else {
            attempt.settle(slow, false);
            if let Some(before) = quiet {
                attempt.report_failure(&decision, &err, elapsed, before);
            }
            return Err(FailedDial::logged(flow, decision, err));
        };
        tracing::debug!(
            "[{}] dial {} --> {} error: {err}, retry through {member} (attempt {})",
            flow.network_name(),
            decision.chain_text(),
            flow.remote_text(),
            tried.len() + 1
        );
        if let Some(before) = quiet {
            slow.push(Slow {
                chain: decision.chain.clone(),
                kind: decision.leaf.info().kind,
                elapsed,
                before,
            });
        }
        decision.direct = runtime.outbounds.counts_direct(leaf.as_ref());
        decision.carried.take();
        decision.leaf = leaf;
        decision.chain = chain;
        decision.provider_chain = provider_chain;
        decision.exit_group = exit_group;
        tried.push(member);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    mod attached;

    use super::*;
    use crate::runtime::Tunnel;
    use crate::sniff::{Dispatcher, DispatcherConfig};
    use crate::table::ConnTable;
    use crate::udp::tests::lifecycle::{GateOutbound, test_runtime_with_profile};
    use concord_common::{DialCx, NullSink, Outbound, OutboundInfo, PacketSession};
    use concord_group::{DelayTarget, DelayTest, TestUrl};
    use concord_net::LoopbackGuard;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::{mpsc, oneshot};

    thread_local! {
        pub(crate) static BEFORE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    type PendingDial = oneshot::Sender<io::Result<DuplexStream>>;

    async fn next_dial(pending: &mut mpsc::UnboundedReceiver<PendingDial>) -> PendingDial {
        tokio::time::timeout(DIAL_TIMEOUT, pending.recv())
            .await
            .expect("expected the tunnel to start a dial")
            .unwrap()
    }

    struct SlowConnect {
        direct: Arc<GateOutbound>,
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
    }

    #[async_trait::async_trait]
    impl Outbound for SlowConnect {
        fn info(&self) -> &OutboundInfo {
            self.direct.info()
        }

        async fn connect(&self, _: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
            if dst.port() != 80
                && let Some(pending) = &self.pending
            {
                let (accept, stream) = oneshot::channel();
                pending.send(accept).unwrap();
                return Ok(Box::new(stream.await.unwrap()?));
            }
            let (stream, mut peer) = tokio::io::duplex(1024);
            if dst.port() == 80 {
                tokio::spawn(async move {
                    peer.read_u8().await.unwrap();
                    peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                });
            } else {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            Ok(Box::new(stream))
        }

        async fn associate(
            &self,
            _: &DialCx<'_>,
            _: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            unreachable!()
        }
    }

    async fn smart_tunnel(
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
    ) -> (Tunnel, Arc<Runtime>) {
        smart_tunnel_with(pending, "").await
    }

    async fn smart_tunnel_with(
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
        options: &str,
    ) -> (Tunnel, Arc<Runtime>) {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let profile = concord_config::load_str(
            &format!(
                "proxy-groups:
  - {{name: backup, type: select, proxies: [DIRECT]}}
  - {{name: s, type: smart, proxies: [DIRECT, backup], url: 'http://probe.test/'{options}}}
  - {{name: outer, type: smart, proxies: [s, backup], url: 'http://probe.test/'}}
rules: ['DOMAIN,nested.org,outer', 'MATCH,s']"
            ),
            &Default::default(),
        )
        .unwrap();
        let runtime = test_runtime_with_profile(
            &tunnel,
            tunnel.inner(),
            Arc::new(SlowConnect {
                direct: GateOutbound::direct(false),
                pending,
            }),
            Dispatcher::new(DispatcherConfig::default()),
            profile,
        );
        let probe = DelayTest::new(
            Some(runtime.outbounds.clone()),
            TestUrl::new("http://probe.test/").unwrap(),
            Default::default(),
            Duration::from_secs(5),
        );
        for name in ["DIRECT", "backup", "s"] {
            assert_eq!(probe.run(&DelayTarget::Named, name).await.value, 1);
        }
        tunnel.set_live(Default::default());
        (tunnel, runtime)
    }

    #[tokio::test(start_paused = true)]
    async fn two_slow_successful_tunnel_dials_change_the_next_sites_first_choice() {
        let (tunnel, runtime) = smart_tunnel(None).await;
        for (site, expected) in [
            ("x.org", "DIRECT"),
            ("y.org", "DIRECT"),
            ("z.org", "backup"),
        ] {
            let mut flow = crate::tcp::inner_flow(&Address::new(site, 443), Network::Tcp, None);
            let (_, decision, _) =
                crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &Default::default())
                    .await
                    .map_err(|failed| failed.error)
                    .unwrap();
            assert_eq!(
                &*runtime.outbounds.smart_member(&decision.chain).unwrap(),
                expected
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_still_pending_at_network_change_cannot_lend_its_reply_to_the_new_site() {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let group = runtime.outbounds.group("s").unwrap();
        let outer = runtime.outbounds.group("outer").unwrap();
        let mut meta =
            crate::tcp::inner_flow(&Address::new("nested.org", 443), Network::Tcp, None).meta;
        meta.inbound.kind = concord_common::InboundKind::Socks5;
        let start = || {
            let inner = tunnel.inner().clone();
            let meta = meta.clone();
            tokio::spawn(async move {
                let (mut client, stream) = tokio::io::duplex(64);
                client.write_u8(TLS_RECORD).await.unwrap();
                client.shutdown().await.unwrap();
                crate::tcp::handle(inner, meta, Box::new(stream), None, None).await;
                assert_eq!(client.read_u8().await.unwrap(), 1);
            })
        };
        let answer = |accept: PendingDial, ms| async move {
            let (mut peer, stream) = tokio::io::duplex(64);
            accept.send(Ok(stream)).unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), TLS_RECORD);
            tokio::time::advance(Duration::from_millis(ms)).await;
            peer.write_u8(1).await.unwrap();
        };
        let old = start();
        let delayed = next_dial(&mut pending).await;
        runtime.outbounds.network_changed();
        let fresh = start();
        answer(next_dial(&mut pending).await, 50).await;
        fresh.await.unwrap();
        answer(delayed, 900).await;
        old.await.unwrap();
        for (expected, enclosing) in [("DIRECT", "s"), ("backup", "backup")] {
            let next = start();
            answer(next_dial(&mut pending).await, 900).await;
            next.await.unwrap();
            assert_eq!(group.now(&meta), expected);
            assert_eq!(outer.now(&meta), enclosing);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_books_the_connect_time_on_the_winning_chain_in_both_smart_groups() {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let mut flow = crate::tcp::inner_flow(&Address::new("nested.org", 443), Network::Tcp, None);
        let live = runtime.live();
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let first = next_dial(&mut pending).await;
            first
                .send(Err(io::ErrorKind::ConnectionRefused.into()))
                .unwrap();
            let retry = next_dial(&mut pending).await;
            tokio::time::advance(Duration::from_millis(100)).await;
            retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        let (_, decision, _) = result.map_err(|failed| failed.error).unwrap();
        let chain = &decision.chain;
        assert_eq!(
            chain.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            ["DIRECT", "backup", "s", "outer"]
        );
        let budget = |chain: &[Arc<str>]| {
            runtime
                .outbounds
                .smart_attempt_budget(chain, &flow.meta, None, &[])
        };
        assert_eq!(budget(chain), Some(Duration::from_secs(1)));
        assert_eq!(budget(&chain[2..]), Some(Duration::from_secs(1)));
        assert_eq!(budget(&[chain[0].clone(), chain[2].clone()]), None);
    }

    async fn choice_after_a_refused_dial(network_changes: bool) -> String {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel_with(Some(send), ", max-failed-times: 1").await;
        let mut flow = crate::tcp::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
        let live = runtime.live();
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let first = next_dial(&mut pending).await;
            if network_changes {
                runtime.outbounds.network_changed();
            }
            first
                .send(Err(io::ErrorKind::ConnectionRefused.into()))
                .unwrap();
            let retry = next_dial(&mut pending).await;
            retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        assert!(result.is_ok());
        let fresh = crate::tcp::inner_flow(&Address::new("fresh.org", 443), Network::Tcp, None);
        runtime.outbounds.group("s").unwrap().now(&fresh.meta)
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_dial_ejects_the_member() {
        assert_eq!(choice_after_a_refused_dial(false).await, "backup");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_refused_after_the_network_changed_is_not_booked() {
        assert_eq!(choice_after_a_refused_dial(true).await, "DIRECT");
    }

    async fn choice_after_a_dial_outran_its_budget(network_changes: bool) -> String {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel_with(Some(send), ", max-failed-times: 1").await;
        let live = runtime.live();
        let mut flow = crate::tcp::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let sample = next_dial(&mut pending).await;
            tokio::time::advance(Duration::from_millis(100)).await;
            sample.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        assert!(result.is_ok());
        let mut flow = crate::tcp::inner_flow(&Address::new("y.org", 443), Network::Tcp, None);
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let _outlasted = next_dial(&mut pending).await;
            let retry = next_dial(&mut pending).await;
            if network_changes {
                runtime.outbounds.network_changed();
            }
            retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        assert!(result.is_ok());
        let fresh = crate::tcp::inner_flow(&Address::new("fresh.org", 443), Network::Tcp, None);
        runtime.outbounds.group("s").unwrap().now(&fresh.meta)
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_outran_its_budget_ejects_the_member_once_another_connects() {
        assert_eq!(choice_after_a_dial_outran_its_budget(false).await, "backup");
    }

    #[tokio::test(start_paused = true)]
    async fn a_budget_timeout_settled_after_the_network_changed_is_not_booked() {
        assert_eq!(choice_after_a_dial_outran_its_budget(true).await, "DIRECT");
    }

    fn outcome(end: RelayEnd, first_finished: Option<Direction>) -> RelayOutcome {
        RelayOutcome {
            upload: 10,
            download: 20,
            end,
            first_finished,
        }
    }

    #[test]
    fn remote_finishing_first_is_reported() {
        let end = flow_end(
            &outcome(RelayEnd::Eof, Some(Direction::Download)),
            SystemTime::now(),
        );
        assert_eq!(end.download, 20);
        assert_eq!(end.remote_first, Some(true));
        assert!(!end.cancelled);
    }

    #[test]
    fn local_finishing_first_is_reported() {
        let end = flow_end(
            &outcome(RelayEnd::Eof, Some(Direction::Upload)),
            SystemTime::now(),
        );
        assert_eq!(end.remote_first, Some(false));
    }

    #[test]
    fn a_cancelled_relay_has_no_direction() {
        let end = flow_end(&outcome(RelayEnd::Cancelled, None), SystemTime::now());
        assert_eq!(end.remote_first, None);
        assert!(end.cancelled);
    }

    #[test]
    fn an_attached_relay_reports_no_direction() {
        let end = flow_end(
            &outcome(RelayEnd::Error(io::Error::other("reset")), None),
            SystemTime::now(),
        );
        assert_eq!(end.remote_first, None);
        assert!(!end.cancelled);
    }

    #[test]
    fn the_attempt_deadline_is_the_shorter_of_budget_and_overall() {
        let started = Instant::now();
        let overall = started + Duration::from_secs(5);
        assert_eq!(
            attempt_deadline(started, overall, Some(Duration::from_secs(2))),
            started + Duration::from_secs(2)
        );
        assert_eq!(
            attempt_deadline(started, overall, Some(Duration::from_secs(9))),
            overall
        );
        assert_eq!(attempt_deadline(started, overall, None), overall);
    }

    #[test]
    fn only_a_timeout_at_a_shortened_deadline_is_slow_not_broken() {
        let now = Instant::now();
        let overall = now + Duration::from_secs(5);
        let timed_out = io::Error::from(io::ErrorKind::TimedOut);
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        let early = now + Duration::from_secs(1);
        let later = early + Duration::from_millis(1);
        assert!(budget_ran_out(&timed_out, early, overall, later));
        assert!(!budget_ran_out(&timed_out, overall, overall, overall));
        assert!(!budget_ran_out(&timed_out, early, overall, now));
        assert!(!budget_ran_out(&refused, early, overall, later));
    }
}
