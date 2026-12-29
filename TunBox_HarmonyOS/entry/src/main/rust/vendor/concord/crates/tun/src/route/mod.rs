#[cfg_attr(
    not(windows),
    allow(
        dead_code,
        reason = "only Windows enforces it; the tests run it anywhere"
    )
)]
mod binding;
mod desktop;
#[cfg(windows)]
#[allow(unsafe_code, reason = "IP Helper is a C API")]
mod ip_helper;
mod linux;
mod ranges;
mod strict;
#[cfg(target_os = "macos")]
#[allow(unsafe_code, reason = "SystemConfiguration is a C API")]
mod system_dns;
#[cfg(windows)]
#[allow(unsafe_code, reason = "the Windows Filtering Platform is a C API")]
mod wfp;

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::ops::Range;

use async_trait::async_trait;
#[cfg(any(test, feature = "testing"))]
use concord_common::sync::lock;

use crate::options::{Prefix, TunOptions};
use crate::runner::SelfExclusion;

pub use binding::InterfaceBinding;
pub use desktop::{ManagerBackend, plan_desktop};
pub use linux::plan_linux;
#[cfg(any(linux_host, test))]
pub(crate) use ranges::auto_route_ranges;
pub use ranges::{excluded_uids, subtract};
pub use strict::{Cond, FilterSpec, Layer, StrictRoute, Verdict};

#[cfg(linux_host)]
pub use linux::NetlinkBackend;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Table(u32),
    Goto(u32),
    Nop,
    Unreachable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RulePriority {
    Fixed(u32),
    FromTable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub family: Family,
    pub priority: RulePriority,
    pub action: RuleAction,
    pub invert: bool,
    pub iif: Option<String>,
    pub oif: Option<String>,
    pub src: Option<Prefix>,
    pub dst: Option<Prefix>,
    pub uid_range: Option<(u32, u32)>,
    pub sport: Option<(u16, u16)>,
    pub dport: Option<(u16, u16)>,
    pub suppress_prefixlen: Option<u32>,
    pub fwmark: Option<(u32, u32)>,
}

impl RuleSpec {
    pub fn new(family: Family, priority: RulePriority, action: RuleAction) -> Self {
        RuleSpec {
            family,
            priority,
            action,
            invert: false,
            iif: None,
            oif: None,
            src: None,
            dst: None,
            uid_range: None,
            sport: None,
            dport: None,
            suppress_prefixlen: None,
            fwmark: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub dest: Prefix,
    pub gateway: Option<IpAddr>,
    pub if_index: u32,
    pub table: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Route(RouteSpec),
    Rule(RuleSpec),
    /// Point the system resolver at the interface: `resolvectl` on Linux, a temporary
    /// dynamic store entry on macOS.
    Dns {
        ifname: String,
        if_index: u32,
        servers: Vec<IpAddr>,
    },
    /// Loose reverse-path filtering on the interface when the system runs it strict.
    RpFilter {
        ifname: String,
    },
    /// Windows firewall filters for `strict-route`; they live as long as the session.
    StrictRoute(StrictRoute),
    /// Weak host send off on the other Windows interfaces, and the TUN's default route kept in
    /// use, for as long as the session lives.
    InterfaceBinding(InterfaceBinding),
}

impl Step {
    pub fn describe(&self) -> String {
        match self {
            Step::Route(route) => match route.gateway {
                Some(gateway) => format!("route {} via {gateway}", route.dest),
                None => format!("route {}", route.dest),
            },
            Step::Rule(rule) => match rule.priority {
                RulePriority::Fixed(priority) => {
                    format!("rule {priority} {:?} {:?}", rule.family, rule.action)
                }
                RulePriority::FromTable => {
                    format!("rule dynamic {:?} {:?}", rule.family, rule.action)
                }
            },
            Step::Dns { ifname, .. } => format!("dns on {ifname}"),
            Step::RpFilter { ifname } => format!("rp_filter on {ifname}"),
            Step::StrictRoute(strict) => format!("strict-route on interface {}", strict.if_index),
            Step::InterfaceBinding(binding) => {
                format!("interface binding for {}", binding.tun_name)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Add,
    Delete,
}

/// Which of the routes it added a session deletes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteUndo {
    /// Each one, by its key.
    #[default]
    Installed,
    /// None: the interface takes them with it.
    WithDevice,
}

/// `iproute2_rule_index` and the ten priorities above it; only [`RuleRange::new`] makes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleRange {
    start: u32,
    end: u32,
}

impl RuleRange {
    pub fn new(start: u32) -> io::Result<RuleRange> {
        let end = (start > 0)
            .then(|| start.checked_add(10))
            .flatten()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "iproute2-rule-index {start} must be in 1..={}",
                        u32::MAX - 10
                    ),
                )
            })?;
        Ok(RuleRange { start, end })
    }

    fn holds(self, priority: u32) -> bool {
        (self.start..=self.end).contains(&priority)
    }
}

/// How the plan's rules are cleared: what an earlier run left, before they go in, and the
/// rules themselves as their undo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuleClearing {
    #[default]
    None,
    /// Each of the plan's rules by its selectors without the priority, so a copy an earlier run
    /// left under another priority goes as well (sing-tun `tun_linux.go:1240-1248`).
    Each,
    /// Every rule in Concord's range, whoever added it (sing-tun `tun_linux.go:1250-1268`).
    Range(RuleRange),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub route_undo: RouteUndo,
    pub rule_clearing: RuleClearing,
    pub warnings: Vec<String>,
}

impl Plan {
    /// Where the first rule goes in, the routes before it already in (sing-tun `611d83b7`
    /// `tun_linux.go:398-412`).
    fn sweep_at(&self) -> usize {
        self.steps
            .iter()
            .position(|step| matches!(step, Step::Rule(_)))
            .unwrap_or(self.steps.len())
    }
}

#[derive(Clone, Debug)]
pub struct IfaceInfo {
    pub name: String,
    pub index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Linux,
    MacOs,
    Windows,
    Other,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(linux_host) {
            Os::Linux
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else if cfg!(target_os = "windows") {
            Os::Windows
        } else {
            Os::Other
        }
    }
}

/// What routes, rules and DNS settings the options need on this platform. Android
/// and anything unknown get an empty plan: the `VpnService` owns the routes there.
pub fn plan(os: Os, options: &TunOptions, iface: &IfaceInfo) -> io::Result<Plan> {
    match os {
        Os::Linux => plan_linux(options, iface),
        Os::MacOs | Os::Windows => Ok(plan_desktop(os, options, iface)),
        Os::Other => Ok(Plan::default()),
    }
}

/// A rule listed and gone before its delete counts as neither.
#[derive(Debug, Default)]
pub struct Swept {
    pub removed: usize,
    pub failures: Vec<io::Error>,
}

#[async_trait]
pub trait RuleTable: Send {
    type Rule: Send;

    async fn list(&mut self) -> io::Result<Vec<(u32, Self::Rule)>>;

    /// `Ok(false)` when it was already gone.
    async fn delete(&mut self, rule: Self::Rule) -> io::Result<bool>;
}

pub async fn sweep<T: RuleTable>(table: &mut T, range: RuleRange) -> io::Result<Swept> {
    let mut swept = Swept::default();
    for (priority, rule) in table.list().await? {
        if !range.holds(priority) {
            continue;
        }
        match table.delete(rule).await {
            Ok(true) => swept.removed += 1,
            Ok(false) => {}
            Err(err) => swept.failures.push(err),
        }
    }
    Ok(swept)
}

#[async_trait]
pub trait RouteBackend: Send {
    /// On Linux deleting what is already gone succeeds, as the clearing before an add deletes
    /// by key whatever may be there. A rule is deleted by its selectors without its priority.
    async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()>;

    async fn sweep_rules(&mut self, _range: RuleRange) -> io::Result<Swept> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this route backend cannot list policy rules",
        ))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{step}: {source}")]
pub struct RouteError {
    pub step: String,
    #[source]
    pub source: io::Error,
}

fn sweep_name(range: RuleRange) -> String {
    format!("rules {}-{}", range.start, range.end)
}

/// Undoes what it added; [`RouteUndo`] says which of its routes.
pub struct RouteSession<B: RouteBackend> {
    backend: B,
    plan: Plan,
    /// The steps that went in.
    held: BTreeSet<usize>,
}

impl<B: RouteBackend> RouteSession<B> {
    pub fn new(backend: B, plan: Plan) -> Self {
        RouteSession {
            backend,
            plan,
            held: BTreeSet::new(),
        }
    }

    /// Stops at the first failure other than DNS and leaves the undo to
    /// [`teardown`](Self::teardown).
    pub async fn install(
        &mut self,
        owner: Option<&dyn SelfExclusion>,
    ) -> Result<Vec<String>, RouteError> {
        let mut notes = self.plan.warnings.clone();
        let at = self.plan.sweep_at();
        self.add(0..at, owner, &mut notes).await?;
        let (removed, failures) = self.clear_rules().await;
        if let Some(failure) = failures.into_iter().next() {
            return Err(failure);
        }
        if removed > 0 {
            notes.push(format!("removed {removed} stale policy rules"));
        }
        self.add(at..self.plan.steps.len(), owner, &mut notes)
            .await?;
        Ok(notes)
    }

    async fn add(
        &mut self,
        steps: Range<usize>,
        owner: Option<&dyn SelfExclusion>,
        notes: &mut Vec<String>,
    ) -> Result<(), RouteError> {
        for index in steps {
            let Some(step) = self.plan.steps.get(index) else {
                break;
            };
            match self.backend.apply(Op::Add, step).await {
                Ok(()) => {
                    self.held.insert(index);
                    if let (Step::Dns { servers, .. }, Some(owner)) = (step, owner) {
                        owner.dns_published(servers);
                    }
                }
                // mihomo runs resolvectl detached and ignores its exit status. It fails
                // whenever systemd-resolved cannot see the interface, such as one inside
                // a network namespace, and the tunnel still works without it.
                Err(source) if matches!(step, Step::Dns { .. }) => {
                    notes.push(format!("{}: {source}", step.describe()));
                }
                Err(source) => {
                    return Err(RouteError {
                        step: step.describe(),
                        source,
                    });
                }
            }
        }
        Ok(())
    }

    /// Deletes, last first, what of `steps` went in; the plan's rules go with
    /// [`clear_rules`](Self::clear_rules) instead.
    async fn undo(
        &mut self,
        steps: Range<usize>,
        owner: Option<&dyn SelfExclusion>,
        failures: &mut Vec<RouteError>,
    ) {
        for index in steps.rev() {
            let Some(step) = self.plan.steps.get(index) else {
                continue;
            };
            let undone = self.held.contains(&index)
                && match step {
                    Step::Route(_) => self.plan.route_undo == RouteUndo::Installed,
                    Step::Rule(_) => false,
                    _ => true,
                };
            if undone {
                delete(&mut self.backend, step, failures).await;
                if let (Step::Dns { .. }, Some(owner)) = (step, owner) {
                    owner.dns_published(&[]);
                }
            }
        }
    }

    /// The one place [`RuleClearing`] is carried out: the install stops at its first failure,
    /// the undo reports them all.
    async fn clear_rules(&mut self) -> (usize, Vec<RouteError>) {
        let mut failures = Vec::new();
        let removed = match self.plan.rule_clearing {
            RuleClearing::None => 0,
            RuleClearing::Each => {
                for step in &self.plan.steps {
                    if matches!(step, Step::Rule(_)) {
                        delete(&mut self.backend, step, &mut failures).await;
                    }
                }
                0
            }
            RuleClearing::Range(range) => {
                let failed = |source| RouteError {
                    step: sweep_name(range),
                    source,
                };
                let removed = match self.backend.sweep_rules(range).await {
                    Ok(swept) => {
                        failures.extend(swept.failures.into_iter().map(failed));
                        swept.removed
                    }
                    Err(source) => {
                        failures.push(failed(source));
                        0
                    }
                };
                // The fallback rule of `auto-redirect` sits after the main table's.
                for step in &self.plan.steps {
                    if let Step::Rule(rule) = step
                        && let RulePriority::Fixed(priority) = rule.priority
                        && !range.holds(priority)
                    {
                        delete(&mut self.backend, step, &mut failures).await;
                    }
                }
                removed
            }
        };
        (removed, failures)
    }

    pub async fn teardown(mut self, owner: Option<&dyn SelfExclusion>) -> Vec<RouteError> {
        let mut failures = Vec::new();
        let at = self.plan.sweep_at();
        self.undo(at..self.plan.steps.len(), owner, &mut failures)
            .await;
        failures.extend(self.clear_rules().await.1);
        self.undo(0..at, owner, &mut failures).await;
        failures
    }
}

async fn delete<B: RouteBackend>(backend: &mut B, step: &Step, failures: &mut Vec<RouteError>) {
    if let Err(source) = backend.apply(Op::Delete, step).await {
        failures.push(RouteError {
            step: step.describe(),
            source,
        });
    }
}

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod fake {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;

    /// One policy rule on the fake host, and whether deleting it is refused.
    #[derive(Clone, Copy, Debug)]
    pub struct FakeRule {
        pub priority: u32,
        pub refuse: bool,
    }

    /// Holds the `at`-th operation of kind `op` after its effect is logged and before it
    /// returns: `reached` fires, and it waits for `release`.
    pub struct Gate {
        pub op: Op,
        pub at: usize,
        pub reached: tokio::sync::Notify,
        pub release: tokio::sync::Notify,
    }

    impl Gate {
        pub fn new(op: Op, at: usize) -> Arc<Self> {
            Arc::new(Gate {
                op,
                at,
                reached: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            })
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SweepPoint {
        List,
        DeleteRule,
    }

    /// Holds the first sweep that reaches `point`, before its effect there: `reached` fires,
    /// and it waits for `release`.
    pub struct SweepHold {
        point: SweepPoint,
        taken: AtomicBool,
        pub reached: tokio::sync::Notify,
        pub release: tokio::sync::Notify,
    }

    impl SweepHold {
        pub fn new(point: SweepPoint) -> Arc<Self> {
            Arc::new(SweepHold {
                point,
                taken: AtomicBool::new(false),
                reached: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            })
        }

        async fn pass(&self, point: SweepPoint) {
            if self.point == point && !self.taken.swap(true, Ordering::SeqCst) {
                self.reached.notify_one();
                self.release.notified().await;
            }
        }
    }

    #[derive(Clone, Default)]
    pub struct Recorder {
        pub log: Arc<Mutex<Vec<(Op, String)>>>,
        pub fail_add_at: Option<usize>,
        pub fail_delete_of: Option<usize>,
        pub rules: Arc<Mutex<Vec<FakeRule>>>,
        pub unlisted: bool,
        pub gate: Option<Arc<Gate>>,
        pub sweep_hold: Option<Arc<SweepHold>>,
    }

    #[async_trait]
    impl RouteBackend for Recorder {
        async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()> {
            let (index, fail) = {
                let mut log = lock(&self.log);
                let index = log.iter().filter(|(done, _)| *done == op).count();
                log.push((op, step.describe()));
                let fail = match op {
                    Op::Add => self.fail_add_at == Some(index),
                    Op::Delete => self.fail_delete_of == Some(index),
                };
                (index, fail)
            };
            if let Some(gate) = &self.gate
                && gate.op == op
                && gate.at == index
            {
                gate.reached.notify_one();
                gate.release.notified().await;
            }
            if fail {
                return Err(io::Error::other("boom"));
            }
            Ok(())
        }

        async fn sweep_rules(&mut self, priorities: RuleRange) -> io::Result<Swept> {
            lock(&self.log).push((Op::Delete, sweep_name(priorities)));
            if self.unlisted {
                return Err(io::Error::from_raw_os_error(105));
            }
            let mut table = FakeTable {
                rules: Arc::clone(&self.rules),
                hold: self.sweep_hold.clone(),
            };
            sweep(&mut table, priorities).await
        }
    }

    struct FakeTable {
        rules: Arc<Mutex<Vec<FakeRule>>>,
        hold: Option<Arc<SweepHold>>,
    }

    #[async_trait]
    impl RuleTable for FakeTable {
        type Rule = u32;

        async fn list(&mut self) -> io::Result<Vec<(u32, u32)>> {
            if let Some(hold) = &self.hold {
                hold.pass(SweepPoint::List).await;
            }
            Ok(lock(&self.rules)
                .iter()
                .map(|rule| (rule.priority, rule.priority))
                .collect())
        }

        async fn delete(&mut self, priority: u32) -> io::Result<bool> {
            if let Some(hold) = &self.hold {
                hold.pass(SweepPoint::DeleteRule).await;
            }
            let mut rules = lock(&self.rules);
            let Some(at) = rules.iter().position(|rule| rule.priority == priority) else {
                return Ok(false);
            };
            if rules.get(at).is_some_and(|rule| rule.refuse) {
                return Err(io::Error::from_raw_os_error(1));
            }
            rules.remove(at);
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{FakeRule, Recorder};
    use super::*;

    fn route(dest: &str) -> Step {
        Step::Route(RouteSpec {
            dest: Prefix::parse(dest).unwrap(),
            gateway: None,
            if_index: 1,
            table: None,
        })
    }

    fn rule(priority: u32) -> Step {
        Step::Rule(RuleSpec::new(
            Family::V4,
            RulePriority::Fixed(priority),
            RuleAction::Table(2022),
        ))
    }

    fn dns() -> Step {
        Step::Dns {
            ifname: "tun0".into(),
            if_index: 1,
            servers: vec!["198.18.0.2".parse().unwrap()],
        }
    }

    fn plan_of(dests: &[&str]) -> Plan {
        Plan {
            steps: dests.iter().map(|dest| route(dest)).collect(),
            rule_clearing: RuleClearing::Range(RuleRange::new(9000).unwrap()),
            warnings: vec!["note".into()],
            ..Plan::default()
        }
    }

    fn unswept() -> Plan {
        Plan {
            steps: vec![rule(9000)],
            rule_clearing: RuleClearing::Each,
            ..Plan::default()
        }
    }

    fn desktop(route_undo: RouteUndo) -> Plan {
        Plan {
            steps: vec![
                route("10.0.0.0/8"),
                route("20.0.0.0/8"),
                route("30.0.0.0/8"),
                dns(),
            ],
            route_undo,
            ..Plan::default()
        }
    }

    fn linux_like() -> Plan {
        let mut plan = plan_of(&["10.0.0.0/8", "20.0.0.0/8"]);
        plan.steps.extend([rule(9000), rule(9001), dns()]);
        plan
    }

    fn deletes(recorder: &Recorder) -> Vec<String> {
        lock(&recorder.log)
            .iter()
            .filter(|(op, _)| *op == Op::Delete)
            .map(|(_, what)| what.clone())
            .collect()
    }

    fn adds(recorder: &Recorder) -> Vec<String> {
        lock(&recorder.log)
            .iter()
            .filter(|(op, _)| *op == Op::Add)
            .map(|(_, what)| what.clone())
            .collect()
    }

    #[tokio::test]
    async fn a_backend_that_cannot_list_rules_fails_a_planned_sweep() {
        struct ApplyOnly;

        #[async_trait]
        impl RouteBackend for ApplyOnly {
            async fn apply(&mut self, _op: Op, _step: &Step) -> io::Result<()> {
                Ok(())
            }
        }

        let mut session = RouteSession::new(ApplyOnly, linux_like());
        let err = session.install(None).await.unwrap_err();
        assert_eq!(err.source.kind(), io::ErrorKind::Unsupported);
    }

    #[tokio::test]
    async fn macos_undoes_only_the_routes_that_went_in() {
        let recorder = Recorder {
            fail_add_at: Some(1),
            ..Recorder::default()
        };
        let mut session = RouteSession::new(recorder.clone(), desktop(RouteUndo::Installed));
        assert!(session.install(None).await.is_err());
        assert!(session.teardown(None).await.is_empty());
        assert_eq!(deletes(&recorder), ["route 10.0.0.0/8"]);
    }

    #[tokio::test]
    async fn windows_leaves_its_routes_to_the_adapter() {
        let recorder = Recorder::default();
        let mut session = RouteSession::new(recorder.clone(), desktop(RouteUndo::WithDevice));
        session.install(None).await.unwrap();
        assert!(session.teardown(None).await.is_empty());
        assert_eq!(deletes(&recorder), ["dns on tun0"]);
    }

    #[test]
    fn desktop_plans_say_who_undoes_their_routes() {
        let options = TunOptions {
            auto_route: true,
            inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
            ..TunOptions::default()
        };
        let iface = IfaceInfo {
            name: "utun9".into(),
            index: 9,
        };
        let undo = |os| plan(os, &options, &iface).unwrap().route_undo;
        assert_eq!(undo(Os::MacOs), RouteUndo::Installed);
        assert_eq!(undo(Os::Windows), RouteUndo::WithDevice);
        assert_eq!(undo(Os::Linux), RouteUndo::Installed);
    }

    #[tokio::test]
    async fn install_sweeps_between_the_routes_and_the_rules() {
        let recorder = Recorder::default();
        lock(&recorder.rules).push(FakeRule {
            priority: 9003,
            refuse: false,
        });
        let mut session = RouteSession::new(recorder.clone(), linux_like());
        let notes = session.install(None).await.unwrap();
        assert_eq!(notes, ["note", "removed 1 stale policy rules"]);
        let log: Vec<_> = lock(&recorder.log)
            .iter()
            .map(|(_, what)| what.clone())
            .collect();
        assert_eq!(
            log,
            [
                "route 10.0.0.0/8",
                "route 20.0.0.0/8",
                "rules 9000-9010",
                "rule 9000 V4 Table(2022)",
                "rule 9001 V4 Table(2022)",
                "dns on tun0",
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_install_undoes_what_went_in_and_the_rule_range() {
        let recorder = Recorder {
            fail_add_at: Some(1),
            ..Recorder::default()
        };
        let mut session = RouteSession::new(recorder.clone(), linux_like());
        let err = session.install(None).await.unwrap_err();
        assert_eq!(err.step, "route 20.0.0.0/8");
        assert!(session.teardown(None).await.is_empty());
        assert_eq!(deletes(&recorder), ["rules 9000-9010", "route 10.0.0.0/8"]);
    }

    #[tokio::test]
    async fn rules_are_swept_once_and_only_with_a_sweep() {
        let recorder = Recorder::default();
        let mut session = RouteSession::new(recorder.clone(), linux_like());
        session.install(None).await.unwrap();
        lock(&recorder.log).clear();
        session.teardown(None).await;
        assert_eq!(
            deletes(&recorder),
            [
                "dns on tun0",
                "rules 9000-9010",
                "route 20.0.0.0/8",
                "route 10.0.0.0/8",
            ]
        );

        let recorder = Recorder::default();
        let mut session = RouteSession::new(recorder.clone(), unswept());
        session.install(None).await.unwrap();
        session.teardown(None).await;
        assert_eq!(
            *lock(&recorder.log),
            [
                (Op::Delete, "rule 9000 V4 Table(2022)".to_owned()),
                (Op::Add, "rule 9000 V4 Table(2022)".to_owned()),
                (Op::Delete, "rule 9000 V4 Table(2022)".to_owned()),
            ],
            "without a sweep each rule is deleted by its key before it goes in"
        );
    }

    #[tokio::test]
    async fn a_rule_whose_stale_copy_cannot_be_deleted_is_not_added() {
        let recorder = Recorder {
            fail_delete_of: Some(0),
            ..Recorder::default()
        };
        let mut session = RouteSession::new(recorder.clone(), unswept());
        let err = session.install(None).await.unwrap_err();
        assert_eq!(err.step, "rule 9000 V4 Table(2022)");
        assert!(adds(&recorder).is_empty());
    }

    #[tokio::test]
    async fn a_refused_stale_rule_fails_the_install_before_any_rule() {
        let recorder = Recorder::default();
        lock(&recorder.rules).extend([
            FakeRule {
                priority: 9002,
                refuse: true,
            },
            FakeRule {
                priority: 9004,
                refuse: false,
            },
        ]);
        let mut session = RouteSession::new(recorder.clone(), linux_like());
        let err = session.install(None).await.unwrap_err();
        assert_eq!(err.step, "rules 9000-9010");
        assert_eq!(err.source.raw_os_error(), Some(1));
        assert_eq!(adds(&recorder), ["route 10.0.0.0/8", "route 20.0.0.0/8"]);
        assert_eq!(
            lock(&recorder.rules).len(),
            1,
            "the sweep goes on past a refusal"
        );
    }

    #[tokio::test]
    async fn rules_that_cannot_be_listed_fail_the_install_and_are_reported() {
        let recorder = Recorder {
            unlisted: true,
            ..Recorder::default()
        };
        let mut session = RouteSession::new(recorder.clone(), linux_like());
        let err = session.install(None).await.unwrap_err();
        assert_eq!(err.step, "rules 9000-9010");
        assert_eq!(adds(&recorder), ["route 10.0.0.0/8", "route 20.0.0.0/8"]);
        let failures = session.teardown(None).await;
        let failed: Vec<_> = failures
            .iter()
            .map(|failure| failure.step.as_str())
            .collect();
        assert_eq!(failed, ["rules 9000-9010"]);
    }

    struct Table {
        listed: Option<Vec<(u32, Result<bool, i32>)>>,
        deleted: Vec<u32>,
    }

    #[async_trait]
    impl RuleTable for Table {
        type Rule = (u32, Result<bool, i32>);

        async fn list(&mut self) -> io::Result<Vec<(u32, Self::Rule)>> {
            let listed = self
                .listed
                .clone()
                .ok_or_else(|| io::Error::from_raw_os_error(105))?;
            Ok(listed.into_iter().map(|rule| (rule.0, rule)).collect())
        }

        async fn delete(&mut self, (priority, outcome): Self::Rule) -> io::Result<bool> {
            self.deleted.push(priority);
            outcome.map_err(io::Error::from_raw_os_error)
        }
    }

    #[tokio::test]
    async fn a_sweep_classifies_each_rule() {
        let mut table = Table {
            listed: Some(vec![
                (100, Ok(true)),
                (9000, Ok(true)),
                (9001, Ok(false)),
                (9002, Err(1)),
                (9010, Ok(true)),
                (9011, Ok(true)),
            ]),
            deleted: Vec::new(),
        };
        let swept = sweep(&mut table, RuleRange::new(9000).unwrap())
            .await
            .unwrap();
        assert_eq!(swept.removed, 2);
        assert_eq!(swept.failures.len(), 1);
        assert_eq!(swept.failures[0].raw_os_error(), Some(1));
        assert_eq!(table.deleted, [9000, 9001, 9002, 9010]);

        let mut unlisted = Table {
            listed: None,
            deleted: Vec::new(),
        };
        assert!(
            sweep(&mut unlisted, RuleRange::new(9000).unwrap())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_failing_dns_step_is_a_note_and_keeps_the_rest() {
        let recorder = Recorder {
            fail_add_at: Some(1),
            ..Recorder::default()
        };
        let mut plan = plan_of(&["10.0.0.0/8"]);
        plan.steps.push(dns());
        plan.steps.push(route("20.0.0.0/8"));
        let mut session = RouteSession::new(recorder.clone(), plan);
        let notes = session.install(None).await.unwrap();
        assert!(notes.iter().any(|note| note.starts_with("dns on tun0")));
        assert_eq!(adds(&recorder).len(), 3);
    }

    #[tokio::test]
    async fn teardown_reports_real_errors_and_goes_on() {
        let recorder = Recorder {
            fail_delete_of: Some(2),
            ..Recorder::default()
        };
        lock(&recorder.rules).push(FakeRule {
            priority: 9005,
            refuse: false,
        });
        let mut session = RouteSession::new(recorder.clone(), linux_like());
        session.install(None).await.unwrap();
        lock(&recorder.rules).push(FakeRule {
            priority: 9006,
            refuse: true,
        });
        lock(&recorder.log).clear();
        let failures = session.teardown(None).await;
        let failed: Vec<_> = failures
            .iter()
            .map(|failure| failure.step.as_str())
            .collect();
        assert_eq!(failed, ["rules 9000-9010", "route 20.0.0.0/8"]);
        assert_eq!(deletes(&recorder).len(), 4);
    }

    #[test]
    fn android_and_unknown_platforms_plan_nothing() {
        let options = TunOptions {
            auto_route: true,
            inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
            ..TunOptions::default()
        };
        let iface = IfaceInfo {
            name: "tun0".into(),
            index: 5,
        };
        assert_eq!(plan(Os::Other, &options, &iface).unwrap(), Plan::default());
    }
}
