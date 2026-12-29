use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[cfg(test)]
use concord_common::mesh::NameClaim;
use concord_common::mesh::{
    MeshClaims, NameClaimOutcome, Refused, TAILSCALE, resolve_name_claim, same_name,
};
use concord_common::query_trail::traced;
use concord_common::scripts::RuleScriptRequest;
use concord_common::{
    Address, ConnStep, CoreError, FindProcessMode, Initiator, IpVersion, LookupIps, Network,
    Outbound, OutboundKind, RouteState, TunnelMode, Underlay,
};
use concord_group::{Outbounds, Resolved, Touch};
use concord_rules::{MatchCtx, RouteProgram, RuleRef, Run, Step};
use rand::seq::IndexedRandom;
use tokio::time::timeout;

use crate::flow::FlowState;
use crate::runtime::{LiveOptions, Runtime};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// A script's own requests go out as the core's, which are not asked, so no rule script
/// waits on a run of itself.
async fn ask_script(flow: &FlowState, state: &RouteState, runtime: &Runtime, name: &str) -> bool {
    if flow.is_inner() {
        return false;
    }
    runtime.scripts.rule(name, &rule_request(flow, state)).await
}

fn rule_request(flow: &FlowState, state: &RouteState) -> RuleScriptRequest {
    let meta = &flow.meta;
    let http = state.http.as_deref();
    let protocol = match (http, meta.network) {
        (Some(http), _) if http.url.starts_with("https:") => "HTTPS",
        (Some(_), _) => "HTTP",
        (None, Network::Udp) => "UDP",
        (None, Network::Tcp) => "TCP",
    };
    let user_agent = http
        .and_then(|http| http.user_agent.as_deref())
        .or(meta.inbound.user_agent.as_deref());
    RuleScriptRequest {
        hostname: state
            .host
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| state.ip.map(|ip| ip.to_string())),
        dest_port: meta.dst.port(),
        protocol,
        source_ip: Some(meta.src.ip()),
        source_port: Some(meta.src.port()),
        listen_port: meta.inbound.addr.map(|addr| addr.port()),
        process_path: state.process.as_ref().map(|process| process.path.clone()),
        user_agent: user_agent.map(str::to_string),
        url: http.map(|http| http.url.to_string()),
        dns_result: state.ip_resolved.then(|| match flow.resolved.is_empty() {
            true => state.ip.into_iter().collect(),
            false => flow.resolved.clone(),
        }),
    }
}

pub(crate) struct MatchedRule {
    pub type_name: Arc<str>,
    pub payload: Arc<str>,
    pub index: Option<u32>,
}

/// What the joined network took the flow for.
pub(crate) enum MeshClaim {
    /// The address dialed and reported.
    Addr(IpAddr),
    /// The name, which only the network may answer.
    Name(Arc<str>),
}

pub(crate) struct Decision {
    pub target: String,
    pub leaf: Arc<dyn Outbound>,
    pub direct: bool,
    /// `direct` of the node the leaf handed the attempt to, once one was dialed.
    pub carried: OnceLock<bool>,
    pub chain: Box<[Arc<str>]>,
    pub provider_chain: Box<[Arc<str>]>,
    pub exit_group: Option<Arc<str>>,
    pub rule: Option<MatchedRule>,
    /// A rule ahead of the deciding one waited for an HTTP request the flow does not carry.
    pub http_pending: bool,
    /// Whether the chain passes through a smart group, worked out once when the flow is routed.
    pub smart: bool,
    pub rematched: bool,
    pub claim: Option<MeshClaim>,
}

impl Decision {
    pub(crate) fn counts_direct(&self) -> bool {
        self.carried.get().copied().unwrap_or(self.direct)
    }

    /// Where an attempt for `flow` is aimed once the lookups it already holds are applied.
    pub(crate) fn aim(&self, flow: &FlowState) -> Address {
        self.claimed_target(flow)
            .unwrap_or_else(|| flow.pure_address())
    }

    /// The target the network's claim fixes: the address it took, or the flow's own name when
    /// that is the name it took, kept a name so that only the network answers it.
    pub(crate) fn claimed_target(&self, flow: &FlowState) -> Option<Address> {
        match &self.claim {
            Some(MeshClaim::Addr(ip)) => Some(Address::Socket(SocketAddr::new(*ip, flow.port))),
            Some(MeshClaim::Name(name)) => {
                let host = flow.host.as_ref().filter(|host| same_name(host, name))?;
                Some(Address::Domain(host.clone(), flow.port))
            }
            None => None,
        }
    }

    pub(crate) fn claimed_ip(&self) -> Option<IpAddr> {
        match self.claim {
            Some(MeshClaim::Addr(ip)) => Some(ip),
            _ => None,
        }
    }

    pub(crate) fn claimed_name(&self) -> Option<&str> {
        match &self.claim {
            Some(MeshClaim::Name(name)) => Some(name),
            _ => None,
        }
    }

    fn of(
        outbounds: &Outbounds,
        target: &str,
        resolved: Resolved,
        rule: Option<MatchedRule>,
    ) -> io::Result<Self> {
        match resolved {
            Resolved::Route {
                leaf,
                chain,
                provider_chain,
                exit_group,
                ..
            } => Ok(Decision {
                target: target.to_string(),
                smart: outbounds.has_smart(&chain),
                rematched: false,
                direct: outbounds.counts_direct(leaf.as_ref()),
                carried: OnceLock::new(),
                leaf,
                chain,
                provider_chain,
                exit_group,
                rule,
                http_pending: false,
                claim: None,
            }),
            Resolved::Rematch(leaf) => {
                let info = leaf.info();
                let provider = info.provider.clone().unwrap_or_else(|| Arc::from(""));
                let chain: Box<[Arc<str>]> = Box::new([info.name.clone()]);
                Ok(Decision {
                    target: target.to_string(),
                    provider_chain: Box::new([provider]),
                    direct: outbounds.counts_direct(leaf.as_ref()),
                    carried: OnceLock::new(),
                    leaf,
                    chain,
                    exit_group: None,
                    rule,
                    http_pending: false,
                    smart: false,
                    rematched: false,
                    claim: None,
                })
            }
            Resolved::Rejected(reason) => Err(CoreError::Rejected(reason.to_string()).into()),
            Resolved::Pass | Resolved::PassRule | Resolved::Unknown => {
                Err(CoreError::UnknownNode(target.to_string()).into())
            }
        }
    }

    /// What a later walk of the same target must give again for an outbound IP answer to
    /// stand, or `None` where the walk does not fix the exit. A smart group picks
    /// differently under `Touch::Yes`, and the joined network claims a target only as it
    /// is dialed.
    pub(crate) fn reuse_key(&self, runtime: &Runtime, flow: &FlowState) -> Option<String> {
        let info = self.leaf.info();
        let open = self.smart
            || self.rematched
            || self.exit_group.is_some()
            || matches!(self.leaf.underlay(), Underlay::Policy(_) | Underlay::Dialer)
            || runtime.usable_mesh(flow).is_some()
            || matches!(info.kind, OutboundKind::Tailscale | OutboundKind::EasyTier);
        (!open).then(|| {
            let exit = concord_group::node_exit(info);
            format!("{:?} {:?} {exit}", self.chain, self.provider_chain)
        })
    }

    pub(crate) fn pending(mut self, http_pending: bool) -> Self {
        self.http_pending = http_pending;
        self
    }

    /// Mihomo's `Chains.String`: the outermost name with the exit in brackets.
    pub fn chain_text(&self) -> String {
        match (self.chain.first(), self.chain.last()) {
            (None, _) | (_, None) => String::new(),
            (Some(exit), Some(_)) if self.chain.len() == 1 => exit.to_string(),
            (Some(exit), Some(outer)) => format!("{outer}[{exit}]"),
        }
    }

    pub fn dial_label(&self) -> String {
        match &self.rule {
            Some(rule) => format!(
                "{} (match {}/{})",
                self.target, rule.type_name, rule.payload
            ),
            None => self.target.clone(),
        }
    }

    pub fn match_text(&self, flow: &FlowState, live: &LiveOptions) -> String {
        let source = flow.source_detail();
        let remote = flow.remote_text();
        let network = flow.network_name();
        let chain = self.chain_text();
        if flow.special_proxy.is_some() {
            return format!("[{network}] {source} --> {remote} using {chain}");
        }
        match (&self.rule, live.mode) {
            (Some(rule), _) if rule.payload.is_empty() => {
                format!(
                    "[{network}] {source} --> {remote} match {} using {chain}",
                    rule.type_name
                )
            }
            (Some(rule), _) => format!(
                "[{network}] {source} --> {remote} match {}({}) using {chain}",
                rule.type_name, rule.payload
            ),
            (None, TunnelMode::Global) => {
                format!("[{network}] {source} --> {remote} using GLOBAL")
            }
            (None, TunnelMode::Direct) => {
                format!("[{network}] {source} --> {remote} using DIRECT")
            }
            (None, TunnelMode::Rule) => {
                format!("[{network}] {source} --> {remote} doesn't match any rule using {chain}")
            }
        }
    }
}

pub(crate) async fn lookup_process(flow: &mut FlowState, runtime: &Runtime) {
    if flow.process_looked_up {
        return;
    }
    flow.process_looked_up = true;
    let key = flow.owner_key();
    if let Some(known) = runtime.owner_cache.get(&key, Instant::now()) {
        flow.process = known;
        return;
    }
    flow.process = runtime.platform.find_owner(&key).await.map(Arc::new);
    runtime
        .owner_cache
        .put(key, flow.process.clone(), Instant::now());
}

pub(crate) async fn route(
    flow: &mut FlowState,
    runtime: &Runtime,
    live: &LiveOptions,
    touch: Touch,
) -> io::Result<Decision> {
    let decided = decide(flow, runtime, live, touch).await;
    if decided.is_ok() {
        flow.timing.mark(ConnStep::Routed);
    }
    decided
}

/// `resolveMetadata` and `match`, with the walk through groups and rules made an
/// explicit loop.
async fn decide(
    flow: &mut FlowState,
    runtime: &Runtime,
    live: &LiveOptions,
    touch: Touch,
) -> io::Result<Decision> {
    let host_key = flow.host.clone();
    let host_key = host_key.as_deref();
    if runtime.refuses(flow.meta.inbound.kind) {
        return resolve_named(runtime, flow, host_key, touch, "REJECT");
    }
    if let Some(name) = flow.special_proxy.clone() {
        return resolve_named(runtime, flow, host_key, touch, &name);
    }

    if let Some(host) = host_key
        && let (Some(node), true) = runtime.dns.hosts().search(host, false)
    {
        flow.dst_ip = node.rand_ip();
        flow.ip_resolved = true;
    }

    match live.find_process_mode {
        FindProcessMode::Always => lookup_process(flow, runtime).await,
        FindProcessMode::Strict => {}
        FindProcessMode::Off => flow.process_looked_up = true,
    }

    if let Some(mesh) = runtime.mesh_for(flow) {
        if let Some(host) = flow.rule_host()
            && let Some(owner) = route_mesh_name(host, mesh).await?
        {
            let mut decision = mesh_decision(flow, runtime, host_key, touch, owner.clone())?;
            decision.claim = Some(MeshClaim::Name(owner));
            return Ok(decision);
        }
        if let Some((ip, owner)) = held_ip(flow, mesh) {
            return take_ip(flow, runtime, host_key, touch, ip, owner);
        }
    }

    match live.mode {
        TunnelMode::Direct => return resolve_named(runtime, flow, host_key, touch, "DIRECT"),
        TunnelMode::Global => return resolve_named(runtime, flow, host_key, touch, "GLOBAL"),
        TunnelMode::Rule => {}
    }

    match_rules(flow, runtime, touch, host_key).await
}

async fn route_mesh_name(host: &str, mesh: &dyn MeshClaims) -> io::Result<Option<Arc<str>>> {
    match resolve_name_claim(mesh, host, DNS_TIMEOUT).await {
        // T4 (§13.7 ⑨): a tailnet name that stays Unsettled/Guarded past DNS_TIMEOUT routes to
        // TAILSCALE (fail-closed) rather than leaking to DIRECT/MATCH.
        NameClaimOutcome::Claimed | NameClaimOutcome::TimedOut => Ok(Some(Arc::from(host))),
        NameClaimOutcome::Withdrawn => Err(Refused::error(
            io::ErrorKind::NotConnected,
            "tailnet claim was withdrawn during handover",
        )),
        NameClaimOutcome::NotMine => Ok(None),
    }
}

/// The peer or route that holds the flow's address. A flow with only a name outside the
/// network is not looked up for it: the rules' lookup, or the answer a DIRECT attempt is sent
/// to (`target::prepare`), is judged instead.
fn held_ip(flow: &FlowState, mesh: &dyn MeshClaims) -> Option<(IpAddr, Arc<str>)> {
    let ip = flow.dst_ip?;
    Some((ip, mesh.addr(ip)?))
}

/// The accepted subnet route that holds the address the rules looked up; a peer's stays theirs.
fn routed_ip(flow: &FlowState, mesh: &dyn MeshClaims) -> Option<(IpAddr, Arc<str>)> {
    let ip = flow.dst_ip?;
    Some((ip, mesh.subnet(ip)?))
}

/// The joined network takes the flow for `ip`, which `owner` holds: the flow keeps its name,
/// and the decision's claim is the address dialed and reported.
pub(crate) fn take_ip(
    flow: &FlowState,
    runtime: &Runtime,
    host_key: Option<&str>,
    touch: Touch,
    ip: IpAddr,
    owner: Arc<str>,
) -> io::Result<Decision> {
    let mut decision = mesh_decision(flow, runtime, host_key, touch, owner)?;
    decision.claim = Some(MeshClaim::Addr(ip));
    Ok(decision)
}

fn mesh_decision(
    flow: &FlowState,
    runtime: &Runtime,
    host_key: Option<&str>,
    touch: Touch,
    owner: Arc<str>,
) -> io::Result<Decision> {
    let resolved = runtime
        .outbounds
        .resolve(TAILSCALE, &flow.meta, host_key, touch);
    let rule = MatchedRule {
        type_name: Arc::from("Tailscale"),
        payload: owner,
        index: None,
    };
    Decision::of(&runtime.outbounds, TAILSCALE, resolved, Some(rule))
}

fn resolve_named(
    runtime: &Runtime,
    flow: &FlowState,
    host_key: Option<&str>,
    touch: Touch,
    name: &str,
) -> io::Result<Decision> {
    let resolved = runtime.outbounds.resolve(name, &flow.meta, host_key, touch);
    Decision::of(&runtime.outbounds, name, resolved, None)
}

async fn match_rules(
    flow: &mut FlowState,
    runtime: &Runtime,
    touch: Touch,
    host_key: Option<&str>,
) -> io::Result<Decision> {
    let mut run = if touch == Touch::Yes {
        runtime.program.start()
    } else {
        runtime.program.start_uncounted()
    };
    let mut rematch_chain = Vec::new();
    let decision = walk_rules(&mut run, flow, runtime, touch, host_key, &mut rematch_chain).await;
    let (observed, http_pending) = run.finish();
    flow.observed = observed;
    decision.map(|mut decision| {
        decision.rematched = !rematch_chain.is_empty();
        decision.pending(http_pending)
    })
}

async fn walk_rules<'a>(
    run: &mut Run<'a>,
    flow: &mut FlowState,
    runtime: &'a Runtime,
    touch: Touch,
    host_key: Option<&str>,
    rematch_chain: &mut Vec<Arc<str>>,
) -> io::Result<Decision> {
    let ctx = MatchCtx {
        geo: &runtime.geo,
        dscp: flow.dscp,
    };
    let mut state = flow.route_state();
    if state.special_rules.is_some() {
        run.restart(state.special_rules.as_deref());
    }
    loop {
        match run.step(&flow.meta, &state, &ctx) {
            Step::Done => {
                return resolve_named(runtime, flow, host_key, touch, "DIRECT");
            }
            Step::NeedIp => {
                resolve_rule_ip(flow, runtime).await?;
                state.ip = flow.dst_ip;
                state.ip_resolved = true;
                let mesh = runtime.mesh_for(flow);
                if let Some((ip, owner)) = mesh.and_then(|mesh| routed_ip(flow, mesh)) {
                    return take_ip(flow, runtime, host_key, touch, ip, owner);
                }
            }
            Step::NeedProcess => {
                lookup_process(flow, runtime).await;
                state.process = flow.process.clone();
                state.process_looked_up = true;
            }
            Step::NeedScript { id, name } => {
                if flow.cached_only {
                    return Err(io::Error::other("a rule script may ask the network"));
                }
                let matched = ask_script(flow, &state, runtime, name).await;
                state.scripts.push((id, matched));
            }
            Step::Candidate { target, rule } => {
                // A route that is taken is walked again below when the walk counts, so the
                // chains of this one would be dropped.
                let look = |name: &str| match touch {
                    Touch::Yes => runtime.outbounds.preview(name, &flow.meta, host_key),
                    Touch::No => runtime
                        .outbounds
                        .resolve(name, &flow.meta, host_key, Touch::No),
                };
                let (target, candidate) = match look(target) {
                    Resolved::Rematch(leaf) => {
                        if rematch(flow, &mut state, leaf.as_ref(), rematch_chain) {
                            run.restart(state.special_rules.as_deref());
                            continue;
                        }
                        let name = leaf.info().name.clone();
                        let matched = matched_rule(&runtime.program, rule);
                        return Decision::of(
                            &runtime.outbounds,
                            &name,
                            Resolved::Rematch(leaf),
                            Some(matched),
                        );
                    }
                    Resolved::Unknown | Resolved::Pass => {
                        run.skip();
                        continue;
                    }
                    Resolved::PassRule if run.in_sub_rule() => {
                        run.skip_pass_rule();
                        continue;
                    }
                    Resolved::PassRule => ("REJECT", look("REJECT")),
                    Resolved::Route { udp: false, .. } if flow.meta.network == Network::Udp => {
                        run.skip();
                        continue;
                    }
                    candidate => (target, candidate),
                };
                let resolved = if touch == Touch::Yes && matches!(candidate, Resolved::Route { .. })
                {
                    runtime
                        .outbounds
                        .resolve(target, &flow.meta, host_key, touch)
                } else {
                    candidate
                };
                let matched = matched_rule(&runtime.program, rule);
                return Decision::of(&runtime.outbounds, target, resolved, Some(matched));
            }
        }
    }
}

fn matched_rule(program: &RouteProgram, rule: RuleRef) -> MatchedRule {
    MatchedRule {
        type_name: program.shared_type_name(rule),
        payload: Arc::from(program.rule_at(rule).payload),
        index: rule.main_index(),
    }
}

fn rematch(
    flow: &mut FlowState,
    state: &mut concord_common::RouteState,
    leaf: &dyn Outbound,
    chain: &mut Vec<Arc<str>>,
) -> bool {
    let Some(update) = leaf.rematch() else {
        return false;
    };
    let cycle = chain.contains(&leaf.info().name);
    if let Some(name) = &update.name {
        state.rematch_name = Some(name.clone());
        flow.rematch_name = Some(name.clone());
    }
    if let Some(sub_rule) = &update.sub_rule {
        state.special_rules = Some(sub_rule.clone());
        flow.special_rules = Some(sub_rule.clone());
    }
    if cycle {
        tracing::warn!("[Rule] rematch cycle detected on {}", leaf.info().name);
        false
    } else {
        chain.push(leaf.info().name.clone());
        true
    }
}

fn pick_ip(ips: &LookupIps) -> Option<IpAddr> {
    let pool = if ips.v4.is_empty() { &ips.v6 } else { &ips.v4 };
    pool.choose(&mut rand::rng()).copied()
}

fn every(ips: &LookupIps) -> impl Iterator<Item = IpAddr> + '_ {
    ips.v4.iter().chain(&ips.v6).copied()
}

async fn resolve_rule_ip(flow: &mut FlowState, runtime: &Runtime) -> io::Result<()> {
    flow.ip_resolved = true;
    let Some(host) = flow.host.clone() else {
        return Ok(());
    };
    flow.timing.mark(ConnStep::DnsStart);
    let found = if flow.cached_only {
        let held = runtime.dns_cached(flow, &host, IpVersion::Dual, Initiator::Rule);
        Ok(held.ok_or_else(|| io::Error::other("the lookup is not cached"))?)
    } else {
        let lookup = runtime.dns_lookup(flow, &host, IpVersion::Dual, Initiator::Rule);
        let (found, queries) = traced(timeout(DNS_TIMEOUT, lookup)).await;
        flow.note_queries(queries);
        found
    };
    flow.timing.mark(ConnStep::DnsEnd);
    match found {
        Ok(Ok(ips)) => {
            flow.dst_ip = pick_ip(&ips);
            flow.resolved = every(&ips).collect();
        }
        Ok(Err(err)) => tracing::debug!("[DNS] resolve {host} error: {err}"),
        Err(_) => tracing::debug!("[DNS] resolve {host} error: timeout"),
    }
    if let Some(ip) = flow.dst_ip {
        tracing::debug!("[DNS] {host} --> {ip}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forwarded_udp_rule_lookup_preserves_a_subnet_claim() {
        use crate::udp::tests::{
            inner,
            lifecycle::{joined_runtime, named_state},
        };
        let (tunnel, inner) = inner();
        let runtime = joined_runtime(
            &tunnel,
            &inner,
            true,
            "hosts: {sub.test: 100.64.0.9}\nrules: ['IP-CIDR,100.64.0.0/10,DIRECT']",
        );
        let mut flow = named_state();
        let mut decision = match_rules(&mut flow, &runtime, Touch::No, Some("sub.test"))
            .await
            .unwrap();
        assert!(flow.ip_resolved);
        assert_eq!(decision.claimed_ip(), Some("100.64.0.9".parse().unwrap()));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let (target, _) = crate::target::datagram_target(&runtime, &flow, &mut decision, deadline)
            .await
            .unwrap();
        assert!(!target.exit);
    }

    #[tokio::test]
    async fn a_route_the_joined_network_may_claim_offers_nothing_to_reuse() {
        use crate::udp::tests::{
            inner,
            lifecycle::{joined_runtime, named_state},
        };
        let (tunnel, inner) = inner();
        let runtime = joined_runtime(&tunnel, &inner, true, "{}");
        let mut flow = named_state();
        flow.special_proxy = Some(Arc::from("DIRECT"));
        let decision = route(&mut flow, &runtime, &runtime.live(), Touch::No)
            .await
            .unwrap();
        assert_eq!(decision.reuse_key(&runtime, &flow), None);
        flow.mesh_use = crate::flow::MeshUse::Barred;
        assert!(decision.reuse_key(&runtime, &flow).is_some());
    }

    #[test]
    fn a_rule_script_reads_every_address_the_rules_resolved() {
        let meta = concord_common::FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: concord_common::InboundInfo::new(concord_common::InboundKind::Socks5),
            src: "10.0.0.1:1000".parse().unwrap(),
            dst: concord_common::Address::new("a.example", 443),
        };
        let mut flow = FlowState::new(meta);
        flow.ip_resolved = true;
        flow.dst_ip = Some("1.1.1.1".parse().unwrap());
        let only = rule_request(&flow, &flow.route_state());
        assert_eq!(only.dns_result, Some(vec!["1.1.1.1".parse().unwrap()]));
        flow.resolved = ["2.2.2.2", "1.1.1.1", "2001:db8::1"]
            .map(|ip| ip.parse().unwrap())
            .to_vec();
        let every = rule_request(&flow, &flow.route_state());
        assert_eq!(every.dns_result.as_deref(), Some(&flow.resolved[..]));
    }

    #[test]
    fn a_v4_answer_wins_over_v6_and_v6_is_the_fallback() {
        let v4: Vec<IpAddr> = ["1.1.1.1", "2.2.2.2"]
            .map(|ip| ip.parse().unwrap())
            .to_vec();
        let v6: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap()];
        let both = LookupIps {
            v4: v4.clone(),
            v6: v6.clone(),
        };
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let ip = pick_ip(&both).unwrap();
            assert!(v4.contains(&ip));
            seen.insert(ip);
        }
        assert_eq!(seen.len(), 2);
        let only_v6 = LookupIps { v4: Vec::new(), v6 };
        assert_eq!(pick_ip(&only_v6), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(pick_ip(&LookupIps::default()), None);
    }

    struct StuckUnsettledMesh;

    #[async_trait::async_trait]
    impl MeshClaims for StuckUnsettledMesh {
        fn name(&self, host: &str) -> NameClaim {
            if host.ends_with(".corp.example") {
                NameClaim::Unsettled
            } else {
                NameClaim::No
            }
        }

        fn addr(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn subnet(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn has_subnets(&self) -> bool {
            false
        }

        async fn settled(&self) {
            std::future::pending::<()>().await;
        }

        async fn answer(&self, _host: &str, _query: &[u8]) -> io::Result<Vec<u8>> {
            Err(io::Error::from(io::ErrorKind::NotConnected))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unsettled_name_past_dns_timeout_remains_claimed_t4() {
        let mesh = StuckUnsettledMesh;
        assert_eq!(
            route_mesh_name("db.corp.example", &mesh).await.unwrap(),
            Some(Arc::from("db.corp.example")),
            "T4: name still Unsettled after DNS_TIMEOUT must remain claimed for TAILSCALE"
        );
        assert_eq!(
            route_mesh_name("public.example", &mesh).await.unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod refuse_tests;
