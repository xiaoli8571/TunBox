mod build;
mod select;
mod smart;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, DialEnv, FlowMeta, InboundInfo, InboundKind, Network,
    NodeDialer, Outbound, OutboundKind, PacketSession, Underlay,
};
use futures_util::future::join_all;
use serde_json::{Map, Value};
use smallvec::SmallVec;
use tokio_util::sync::CancellationToken;

use crate::check::{self, Check};
use crate::error::{GroupError, ProviderError};
use crate::first_write::FirstWrite;
use crate::group::{Group, Pick, Policy, Touch};
use crate::node::{Ghost, Item, Leaf, Node};
use crate::provider::{self, ProviderNodes, ProxyProvider};
use crate::shared::Shared;

pub use self::select::{Prepared, SelectError, Staged};

pub(crate) enum Entry {
    Leaf(Arc<Leaf>),
    Group(Arc<Group>),
    Ghost(Arc<Ghost>),
}

pub(crate) enum Found {
    Node(Node),
    Ghost(Arc<Ghost>),
}

pub enum Resolved {
    Route {
        leaf: Arc<dyn Outbound>,
        chain: Box<[Arc<str>]>,
        provider_chain: Box<[Arc<str>]>,
        exit_group: Option<Arc<str>>,
        udp: bool,
    },
    Rematch(Arc<dyn Outbound>),
    Pass,
    PassRule,
    Rejected(Arc<str>),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chains {
    Build,
    Skip,
}

type Hops = SmallVec<[Arc<str>; 4]>;
type Chain = Box<[Arc<str>]>;

fn non_route(leaf: &Leaf) -> Option<Resolved> {
    match leaf.info().kind {
        OutboundKind::Pass => Some(Resolved::Pass),
        OutboundKind::PassRule => Some(Resolved::PassRule),
        OutboundKind::Rematch => Some(Resolved::Rematch(leaf.outbound().clone())),
        _ => None,
    }
}

/// Both run from the node that dials out to the outermost group; only the node has a provider.
fn route_chains(leaf: &Leaf, groups: Hops) -> (Chain, Chain) {
    static NO_PROVIDER: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(""));
    let hops = groups.len() + 1;
    let mut chain = Vec::with_capacity(hops);
    chain.push(leaf.name().clone());
    chain.extend(groups.into_iter().rev());
    let mut provider_chain = Vec::with_capacity(hops);
    provider_chain.push(leaf.provider().unwrap_or(&NO_PROVIDER).clone());
    provider_chain.resize(hops, NO_PROVIDER.clone());
    (chain.into(), provider_chain.into())
}

pub fn load_balancer_exit(group: &str) -> String {
    format!("{group:?} LoadBalance ")
}

pub fn node_exit(info: &concord_common::OutboundInfo) -> String {
    format!(
        "{:?} {} {}",
        info.name.as_ref(),
        info.kind.wire_name(),
        info.addr
    )
}

/// The granularity of tokio's timer (`tokio::time::sleep`: "operates at millisecond granularity"): a smart
/// group's next change is waited for at least this long, so a change due now is looked at once it has happened.
const TIMER_TICK: Duration = Duration::from_millis(1);

#[cfg(test)]
std::thread_local! {
    static REFRESH_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_refresh_visits() -> usize {
    REFRESH_VISITS.with(|visits| visits.replace(0))
}

struct PickEntry {
    pick: String,
    members_id: u64,
}

#[derive(Default)]
struct PickCache {
    picks: HashMap<Arc<str>, PickEntry>,
    selection_version: u64,
}

pub struct Outbounds {
    pub(crate) shared: Arc<Shared>,
    env: ArcSwap<DialEnv>,
    me: Weak<Outbounds>,
    table: HashMap<Arc<str>, Entry>,
    groups: Vec<Arc<Group>>,
    builtin_global: bool,
    node_order: Vec<Arc<str>>,
    providers: Vec<Arc<ProxyProvider>>,
    checks: Vec<Arc<Check>>,
    last_picks: Mutex<PickCache>,
    background: AtomicBool,
}

pub(crate) fn dummy_flow(dst: Address, network: Network) -> FlowMeta {
    FlowMeta {
        dscp: 0,
        network,
        inbound: InboundInfo::new(InboundKind::Inner),
        src: SocketAddr::from(([0, 0, 0, 0], 0)),
        dst,
    }
}

type Dialed = (Arc<dyn Outbound>, Box<[Arc<str>]>, bool);

impl Outbounds {
    pub fn env(&self) -> Arc<DialEnv> {
        self.env.load_full()
    }

    /// `config.update` changes these without a rebuild; a dial under way keeps
    /// what it started with.
    pub fn set_dial_flags(&self, tcp_concurrent: bool, ipv6: bool) {
        let mut env = (*self.env.load_full()).clone();
        env.tcp_concurrent = tcp_concurrent;
        env.ipv6 = ipv6;
        self.env.store(Arc::new(env));
    }

    pub(crate) fn node_order(&self) -> &[Arc<str>] {
        &self.node_order
    }

    pub(crate) fn table(&self) -> &HashMap<Arc<str>, Entry> {
        &self.table
    }

    pub(crate) fn builtin_global(&self) -> bool {
        self.builtin_global
    }

    pub fn groups(&self) -> &[Arc<Group>] {
        &self.groups
    }

    pub fn providers(&self) -> Vec<Arc<ProxyProvider>> {
        self.providers.clone()
    }

    pub fn provider_warnings(&self) -> Vec<concord_config::Warning> {
        let platform = self.shared.platform;
        let mut warnings = Vec::new();
        for provider in &self.providers {
            warnings.extend(
                provider
                    .current_nodes()
                    .report()
                    .read_provider_nodes(platform),
            );
        }
        warnings
    }

    pub fn provider(&self, name: &str) -> Option<Arc<ProxyProvider>> {
        self.providers
            .iter()
            .find(|provider| provider.name().as_ref() == name)
            .cloned()
    }

    pub(crate) fn checks(&self) -> &[Arc<Check>] {
        &self.checks
    }

    fn provider_node(
        &self,
        name: &str,
    ) -> Option<(&ProxyProvider, arc_swap::Guard<Arc<ProviderNodes>>, usize)> {
        self.providers.iter().find_map(|provider| {
            let snapshot = provider.current_nodes();
            let index = snapshot.winner(name)?;
            Some((provider.as_ref(), snapshot, index))
        })
    }

    /// Provider nodes shadow the profile's own on a name clash.
    pub(crate) fn lookup(&self, name: &str) -> Option<Found> {
        if let Some((_, snapshot, index)) = self.provider_node(name) {
            return Some(match snapshot.items().get(index)? {
                Item::Live(node) => Found::Node(node.clone()),
                Item::Ghost(ghost) => Found::Ghost(ghost.clone()),
            });
        }
        match self.table.get(name)? {
            Entry::Leaf(leaf) => Some(Found::Node(Node::Leaf(leaf.clone()))),
            Entry::Group(group) => Some(Found::Node(Node::Group(group.clone()))),
            Entry::Ghost(ghost) => Some(Found::Ghost(ghost.clone())),
        }
    }

    pub fn node(&self, name: &str) -> Option<Node> {
        match self.lookup(name)? {
            Found::Node(node) => Some(node),
            Found::Ghost(_) => None,
        }
    }

    pub fn group(&self, name: &str) -> Option<Arc<Group>> {
        match self.lookup(name)? {
            Found::Node(Node::Group(group)) => Some(group),
            _ => None,
        }
    }

    pub fn resolve(
        &self,
        name: &str,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> Resolved {
        self.resolve_with(name, flow, host, touch, Chains::Build)
    }

    /// `resolve` that touches no health check and leaves a route's chains empty, for a caller
    /// that only asks what a name leads to.
    pub fn preview(&self, name: &str, flow: &FlowMeta, host: Option<&str>) -> Resolved {
        self.resolve_with(name, flow, host, Touch::No, Chains::Skip)
    }

    pub fn counts_direct(&self, leaf: &dyn Outbound) -> bool {
        match leaf.underlay() {
            Underlay::Own | Underlay::Dialer => leaf.info().kind.is_direct(),
            Underlay::Device => true,
            Underlay::Policy(name) => self.node(name).is_some_and(|node| node.only_direct()),
        }
    }

    fn tell_carrier(&self, cx: &DialCx<'_>, leaf: &dyn Outbound) {
        if let Some(carrier) = cx.carrier {
            let _ = carrier.set(self.counts_direct(leaf));
        }
    }

    fn resolve_with(
        &self,
        name: &str,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
        chains: Chains,
    ) -> Resolved {
        match self.lookup(name) {
            Some(Found::Node(node)) => self.walk_with(node, flow, host, touch, chains),
            Some(Found::Ghost(ghost)) => Resolved::Rejected(Arc::from(format!(
                "proxy {} is not supported by this core: {}",
                ghost.name, ghost.reason
            ))),
            None => Resolved::Unknown,
        }
    }

    pub(crate) fn walk(
        &self,
        start: Node,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> Resolved {
        self.walk_with(start, flow, host, touch, Chains::Build)
    }

    pub(crate) fn udp_of(&self, node: &Node) -> bool {
        let flow = dummy_flow(Address::new("", 0), Network::Tcp);
        self.walk_nodes(node.clone(), &flow, None, Touch::No, |node| match node {
            Node::Leaf(leaf) => Break(leaf.info().udp),
            Node::Group(group) => group.udp_decision().map_or(Continue(group), Break),
        })
        .unwrap_or(false)
    }

    /// Visit before picking: a group can answer a capability query without selecting a member.
    fn walk_nodes<T>(
        &self,
        mut node: Node,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
        mut visit: impl FnMut(Node) -> ControlFlow<T, Arc<Group>>,
    ) -> Result<T, Arc<str>> {
        // Cycles are refused at load, as mihomo does, so a walk visits each entry at most once.
        for _ in 0..=self.table.len() {
            let group = match visit(node) {
                Break(answer) => return Ok(answer),
                Continue(group) => group,
            };
            node = match group.pick(flow, host, touch) {
                Pick::Node(next) => next,
                Pick::Rejected { reason, .. } => return Err(reason),
            };
        }
        Err(Arc::from("proxy groups are nested too deep"))
    }

    fn walk_with(
        &self,
        start: Node,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
        chains: Chains,
    ) -> Resolved {
        let mut path = Hops::new();
        let mut exit_group = None;
        let mut udp = None;
        let leaf = match self.walk_nodes(start, flow, host, touch, |node| match node {
            Node::Leaf(leaf) => Break(leaf),
            Node::Group(group) => {
                if chains == Chains::Build {
                    path.push(group.name().clone());
                }
                udp = udp.or_else(|| group.udp_decision());
                if group.is_load_balance() {
                    exit_group.get_or_insert_with(|| group.name().clone());
                }
                Continue(group)
            }
        }) {
            Ok(leaf) => leaf,
            Err(reason) => return Resolved::Rejected(reason),
        };
        if let Some(result) = non_route(&leaf) {
            return result;
        }
        let (chain, provider_chain) = match chains {
            Chains::Build => route_chains(&leaf, path),
            Chains::Skip => Default::default(),
        };
        Resolved::Route {
            leaf: leaf.outbound().clone(),
            chain,
            provider_chain,
            exit_group,
            udp: udp.unwrap_or(leaf.info().udp),
        }
    }

    /// `"name" Type addr`, the identity a probe reports as the exit. A load
    /// balancer stands for its members, so it is the exit itself.
    pub fn exit_identity(&self, resolved: &Resolved) -> Option<String> {
        if let Resolved::Rematch(leaf) = resolved {
            return Some(node_exit(leaf.info()));
        }
        let Resolved::Route {
            leaf, exit_group, ..
        } = resolved
        else {
            return None;
        };
        Some(match exit_group {
            Some(group) => load_balancer_exit(group),
            None => node_exit(leaf.info()),
        })
    }

    /// After the leaf, each hop already denotes a configured group, even if a provider now shadows it.
    fn chain_group(&self, name: &str) -> Option<&Arc<Group>> {
        match self.table.get(name)? {
            Entry::Group(group) => Some(group),
            _ => None,
        }
    }

    pub(super) fn seed_picks(&self) {
        let mut cache = lock(&self.last_picks);
        let _ = self.refresh_picks_into(&mut cache, true);
    }

    /// Counts a Moved when any pick differs from the last one seen.
    pub fn refresh_picks(&self) {
        self.refresh_picks_inner(true);
    }

    pub(crate) fn refresh_dirty_picks(&self) {
        self.refresh_picks_inner(false);
    }

    fn refresh_picks_inner(&self, force_full: bool) {
        let changed = {
            let mut cache = lock(&self.last_picks);
            self.refresh_picks_into(&mut cache, force_full)
        };
        if changed {
            self.shared.route.moved();
        }
    }

    pub(crate) fn smart_due(&self) -> Option<Duration> {
        self.groups
            .iter()
            .filter_map(|group| group.smart()?.next_change(group))
            .min()
    }

    fn refresh_picks_into(&self, cache: &mut PickCache, force_full: bool) -> bool {
        let flow = dummy_flow(Address::new("", 0), Network::Tcp);
        let sel_ver = self.shared.selections.version();
        let full = force_full || sel_ver != cache.selection_version;
        let mut changed = false;
        for group in &self.groups {
            if !group.is_selectable() {
                continue;
            }
            let dirty = group.health_watch().take_dirty();
            let cached_id = cache.picks.get(group.name()).map(|entry| entry.members_id);
            let members_unchanged =
                cached_id.is_some() && group.current_members_id_if_fresh() == cached_id;
            if !full && !dirty && !group.is_smart() && members_unchanged {
                continue;
            }
            #[cfg(test)]
            REFRESH_VISITS.with(|visits| visits.set(visits.get() + 1));
            let (pick, members_id) = group.now_with_members_id(&flow);
            match cache.picks.get_mut(group.name()) {
                Some(previous) => {
                    previous.members_id = members_id;
                    if previous.pick != pick {
                        previous.pick = pick;
                        changed = true;
                    }
                }
                None => {
                    cache
                        .picks
                        .insert(group.name().clone(), PickEntry { pick, members_id });
                    changed = true;
                }
            }
        }
        cache.selection_version = sel_ver;
        changed
    }

    pub fn reset_sessions(&self) {
        self.each_leaf(|outbound| outbound.reset_sessions());
    }

    pub fn link_changed(&self) {
        self.each_leaf(|outbound| outbound.link_changed());
    }

    fn each_leaf(&self, mut visit: impl FnMut(&dyn Outbound)) {
        for entry in self.table.values() {
            if let Entry::Leaf(leaf) = entry {
                visit(&**leaf.outbound());
            }
        }
        for provider in &self.providers {
            for item in provider.nodes().items() {
                if let Item::Live(Node::Leaf(leaf)) = item {
                    visit(&**leaf.outbound());
                }
            }
        }
    }

    /// Only an unclaimed name may fall back to the profile, even if the provider is unreadable.
    pub async fn definition(
        &self,
        name: &str,
    ) -> Option<Result<Map<String, Value>, ProviderError>> {
        let (provider, snapshot, index) = self.provider_node(name)?;
        Some(
            provider
                .definition_at(arc_swap::Guard::into_inner(snapshot), index)
                .await,
        )
    }

    /// `answered` holds back the outcome of each provider's first load; see
    /// `provider::run`.
    pub fn start_background(
        self: &Arc<Self>,
        stop: CancellationToken,
        answered: CancellationToken,
    ) {
        if self.background.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let refresher_stop = stop.child_token();
        let refresher_owner = weak.clone();
        let mut due = self.smart_due();
        self.shared.tasks.spawn(async move {
            loop {
                let Some(outbounds) = refresher_owner.upgrade() else {
                    return;
                };
                let notified = outbounds.shared.clone();
                drop(outbounds);
                let wait = async move {
                    match due {
                        Some(due) => tokio::time::sleep(due.max(TIMER_TICK)).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = refresher_stop.cancelled() => return,
                    _ = notified.refresh.notified() => {}
                    () = wait => {}
                }
                let Some(outbounds) = refresher_owner.upgrade() else {
                    return;
                };
                // Before the refresh: a change landing between the two then shows in the refresh and leaves `due`
                // at or before now, one wake too many rather than none.
                due = outbounds.smart_due();
                outbounds.refresh_dirty_picks();
            }
        });
        for provider in &self.providers {
            self.shared.tasks.spawn(provider::run(
                Arc::downgrade(provider),
                stop.child_token(),
                answered.clone(),
            ));
        }
        for check in &self.checks {
            if let Some(period) = check.period() {
                self.shared.tasks.spawn(check::process(
                    check.clone(),
                    weak.clone(),
                    stop.clone(),
                    period,
                ));
            }
        }
    }

    /// Counts a failed dial against the groups it went through, which test
    /// their members after enough failures. A fallback or load balancer only
    /// counts TCP, as mihomo's `ListenPacketContext` of those never reports.
    pub fn note_dial_failed(
        &self,
        chain: &[Arc<str>],
        leaf_kind: OutboundKind,
        network: Network,
        err: &io::Error,
    ) {
        for (position, name) in chain.iter().enumerate().skip(1) {
            let Some(Entry::Group(group)) = self.table.get(name) else {
                continue;
            };
            let counts = match group.policy() {
                Policy::UrlTest { .. } | Policy::Smart { .. } => true,
                Policy::Fallback | Policy::LoadBalance(_) => network == Network::Tcp,
                _ => false,
            };
            if !counts {
                continue;
            }
            let child = (position == 1).then_some(leaf_kind);
            if group.dial_failed(child, err)
                && let Some(outbounds) = self.me.upgrade()
            {
                let group = group.clone();
                self.shared.tasks.spawn(async move {
                    join_all(group.checks().map(|check| check.check(&outbounds))).await;
                    group.finish_checking();
                });
            }
        }
    }

    /// Counts a dialed stream's first write for the groups it went through,
    /// once, when the stream still holds its protocol header back: a success
    /// clears their failure count, a failure counts like a failed dial.
    pub fn watch_first_write(
        &self,
        chain: &[Arc<str>],
        leaf_kind: OutboundKind,
        stream: BoxStream,
    ) -> BoxStream {
        let counted = chain.iter().skip(1).any(|name| {
            matches!(
                self.table.get(name),
                Some(Entry::Group(group)) if matches!(
                    group.policy(),
                    Policy::UrlTest { .. }
                        | Policy::Smart { .. }
                        | Policy::Fallback
                        | Policy::LoadBalance(_)
                )
            )
        });
        if !counted || !stream.needs_handshake() {
            return stream;
        }
        let me = self.me.clone();
        let chain = chain.to_vec();
        Box::new(FirstWrite::new(
            stream,
            Box::new(move |result| {
                let Some(outbounds) = me.upgrade() else {
                    return;
                };
                match result {
                    Ok(()) => outbounds.note_dial_succeeded(&chain),
                    Err(err) => outbounds.note_dial_failed(&chain, leaf_kind, Network::Tcp, err),
                }
            }),
        ))
    }

    pub(crate) fn note_dial_succeeded(&self, chain: &[Arc<str>]) {
        for name in chain.iter().skip(1) {
            if let Some(Entry::Group(group)) = self.table.get(name) {
                group.dial_succeeded();
            }
        }
    }

    fn dial_target(
        &self,
        name: &str,
        cx: &DialCx<'_>,
        dst: &Address,
        network: Network,
    ) -> io::Result<Dialed> {
        let flow = dummy_flow(dst.clone(), network);
        match self.resolve(name, &flow, dst.domain(), Touch::Yes) {
            Resolved::Route {
                leaf, chain, udp, ..
            } => {
                let leaf_name = leaf.info().name.clone();
                if let Err(err) = cx.enter(&leaf_name) {
                    self.report_if_loop(&err);
                    return Err(err);
                }
                Ok((leaf, chain, udp))
            }
            Resolved::Rematch(leaf) => {
                let chain = vec![leaf.info().name.clone()].into();
                Ok((leaf, chain, true))
            }
            Resolved::Pass | Resolved::PassRule => {
                Err(io::Error::other(GroupError::CannotDial(name.to_owned())))
            }
            Resolved::Rejected(_) => Err(CoreError::QuarantinedNode(name.to_string()).into()),
            Resolved::Unknown => Err(CoreError::UnknownNode(name.to_string()).into()),
        }
    }

    fn report_if_loop(&self, err: &io::Error) {
        if let Some(CoreError::DialerLoop(name)) = CoreError::of(err) {
            self.shared.report_loop(&Arc::from(name.as_str()));
        }
    }
}

#[async_trait]
impl NodeDialer for Outbounds {
    async fn dial_via(&self, name: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let (leaf, chain, _) = self.dial_target(name, cx, dst, Network::Tcp)?;
        self.tell_carrier(cx, leaf.as_ref());
        let kind = leaf.info().kind;
        match leaf.connect(cx, dst).await {
            Ok(stream) => Ok(self.watch_first_write(&chain, kind, stream)),
            Err(err) => {
                self.report_if_loop(&err);
                self.note_dial_failed(&chain, kind, Network::Tcp, &err);
                Err(err)
            }
        }
    }

    async fn associate_via(
        &self,
        name: &str,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let (leaf, chain, udp) = self.dial_target(name, cx, hint, Network::Udp)?;
        if !udp {
            return Err(CoreError::UdpUnsupported(name.to_string()).into());
        }
        self.tell_carrier(cx, leaf.as_ref());
        let result = leaf.associate(cx, hint).await;
        if let Err(err) = &result {
            self.report_if_loop(err);
            self.note_dial_failed(&chain, leaf.info().kind, Network::Udp, err);
        }
        result
    }
}

#[cfg(test)]
mod fixtures {
    use super::*;

    impl Outbounds {
        /// mihomo's `exitOfChains`: read from the outermost group to meet the balancer a route stops at.
        pub(crate) fn exit_of_chains(&self, chains: &[String]) -> Option<String> {
            for name in chains.iter().skip(1).rev() {
                if self
                    .chain_group(name)
                    .is_some_and(|group| group.is_load_balance())
                {
                    return Some(load_balancer_exit(name));
                }
            }
            match self.node(chains.first()?)? {
                Node::Leaf(leaf) => Some(node_exit(leaf.info())),
                Node::Group(group) => Some(format!(
                    "{:?} {} ",
                    group.name().as_ref(),
                    group.type_name()
                )),
            }
        }
    }
}
