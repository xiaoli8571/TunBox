use std::borrow::{Borrow, Cow};
use std::collections::HashMap;
use std::sync::Arc;

use concord_common::domain::lowercase;
use concord_common::{InboundKind, Network};
use concord_config::filter::{Matcher, compile_pattern};
use concord_config::mitm::{delegatable_within_nfa_limit, regex_source};
use concord_config::rule::{
    Cond, NetworkKind, RuleDef, RuleLines, SubRuleError, parse_rule, resolve_sub_target,
    sub_rule_section, verify_sub_rules,
};
use indexmap::IndexMap;

use crate::Behavior;
use crate::eval::{GeoIpSource, Node, PortKind, ProcessMode, inbound_bit};
use crate::geo::{GeoError, GeoFile};
use crate::payload::cond_payload;
use crate::program::{CompileEnv, CompileError, Demands, RouteProgram};
use crate::ruleset::RuleSetHandle;
use crate::runs::{CompiledUrl, UrlNode, UrlSlots};

mod classical;
mod list;

pub(crate) use classical::compile_classical;
use list::compile_list;

#[derive(Clone, Copy)]
enum ProgramScope<'a> {
    Main,
    SubRule(&'a str),
}

impl ProgramScope<'_> {
    fn section(self) -> Cow<'static, str> {
        match self {
            Self::Main => Cow::Borrowed("rules"),
            Self::SubRule(name) => Cow::Owned(sub_rule_section(name)),
        }
    }
}

struct Loc<'a> {
    section: &'a str,
    index: usize,
    line: &'a str,
}

impl Loc<'_> {
    fn invalid(&self, message: impl Into<String>) -> CompileError {
        CompileError::Invalid {
            section: self.section.to_string(),
            index: self.index,
            line: self.line.to_string(),
            message: message.into(),
        }
    }

    fn unknown_sub_rule(&self, name: &str) -> CompileError {
        CompileError::UnknownSubRule {
            section: self.section.to_string(),
            index: self.index,
            line: self.line.to_string(),
            name: name.to_string(),
        }
    }

    fn geo(&self, source: GeoError) -> CompileError {
        CompileError::Geo {
            section: self.section.to_string(),
            index: self.index,
            line: self.line.to_string(),
            source,
        }
    }
}

type RuleSetUse = (Arc<RuleSetHandle>, bool, bool);

enum CompileMode<'s> {
    /// The URL slots and the rule sets the program depends on.
    Program(&'s mut UrlSlots, &'s mut Vec<RuleSetUse>),
    Classical,
}

struct Cx<'e> {
    env: &'e CompileEnv,
    targets: Vec<Box<str>>,
    target_ids: HashMap<String, u32>,
    sub_ids: HashMap<&'e str, u32>,
    empty_sub: u32,
    demands: Demands,
    mode: CompileMode<'e>,
    scope: ProgramScope<'e>,
    deferred_geo: Vec<GeoFile>,
    scripts: Vec<Box<str>>,
}

impl<'e> Cx<'e> {
    fn new(env: &'e CompileEnv, mode: CompileMode<'e>) -> Self {
        Cx {
            env,
            targets: Vec::new(),
            target_ids: HashMap::new(),
            sub_ids: HashMap::new(),
            empty_sub: 0,
            demands: Demands::default(),
            mode,
            scope: ProgramScope::Main,
            deferred_geo: Vec::new(),
            scripts: Vec::new(),
        }
    }

    fn is_program(&self) -> bool {
        matches!(self.mode, CompileMode::Program(..))
    }

    fn section(&self) -> Cow<'static, str> {
        match self.mode {
            CompileMode::Program(..) => self.scope.section(),
            CompileMode::Classical => Cow::Borrowed("classical"),
        }
    }

    fn add_url_leaf(&mut self, url: CompiledUrl, loc: &Loc<'_>) -> Result<UrlNode, CompileError> {
        match &mut self.mode {
            CompileMode::Program(slots, _) => {
                Ok(slots.alloc(url, loc.section, loc.index, loc.line))
            }
            CompileMode::Classical => match url {
                CompiledUrl::Fancy(regex) => Ok(UrlNode::Fancy(Box::new(regex))),
                CompiledUrl::Delegated { source, .. } => fancy_regex::Regex::new(&source)
                    .map(|regex| UrlNode::Fancy(Box::new(regex)))
                    .map_err(|err| loc.invalid(err.to_string())),
            },
        }
    }

    fn use_rule_set(&mut self, used: RuleSetUse) {
        if let CompileMode::Program(_, uses) = &mut self.mode {
            uses.push(used);
        }
    }

    fn rule_set(&self, name: &str, loc: &Loc<'_>) -> Result<Arc<RuleSetHandle>, CompileError> {
        let handle = self
            .env
            .rule_sets
            .get(name)
            .ok_or_else(|| CompileError::UnknownRuleSet {
                section: loc.section.to_string(),
                index: loc.index,
                line: loc.line.to_string(),
                name: name.to_string(),
            })?;
        if !self.is_program() {
            match handle.declared() {
                Some(Behavior::Domain | Behavior::IpCidr) => {}
                Some(Behavior::Classical) => {
                    return Err(
                        loc.invalid("classical rule sets cannot reference classical rule sets")
                    );
                }
                // Its content may turn out classical, which could then refer back.
                None => {
                    return Err(loc.invalid(
                        "a classical rule set can only reference a rule set that declares behavior domain or ipcidr",
                    ));
                }
            }
        }
        Ok(handle.clone())
    }

    fn intern(&mut self, target: &str) -> Result<u32, CompileError> {
        if let Some(id) = self.target_ids.get(target) {
            return Ok(*id);
        }
        let id = u32::try_from(self.targets.len()).map_err(|_| CompileError::TooManyTargets)?;
        self.targets.push(target.into());
        self.target_ids.insert(target.to_string(), id);
        Ok(id)
    }
}

pub(crate) fn compile(
    rules: &[RuleDef],
    sub_rules: &IndexMap<String, Vec<RuleDef>>,
    env: &CompileEnv,
) -> Result<RouteProgram, CompileError> {
    compile_from(validated(rules, ProgramScope::Main), sub_rules, env)
}

fn validated<'a>(
    rules: &'a [RuleDef],
    scope: ProgramScope<'a>,
) -> impl Iterator<Item = Result<&'a RuleDef, CompileError>> {
    rules.iter().enumerate().map(move |(index, rule)| {
        rule.cond.validate_nesting().map_err(|err| {
            Loc {
                section: &scope.section(),
                index,
                line: &rule.text,
            }
            .invalid(err.to_string())
        })?;
        Ok(rule)
    })
}

pub(crate) fn compile_lines(
    rules: &RuleLines,
    sub_rules: &IndexMap<String, Vec<RuleDef>>,
    env: &CompileEnv,
) -> Result<RouteProgram, CompileError> {
    let defs = rules.iter().enumerate().map(|(index, line)| {
        parse_rule(line).map_err(|err| CompileError::Invalid {
            section: ProgramScope::Main.section().into_owned(),
            index,
            line: line.to_string(),
            message: err.to_string(),
        })
    });
    compile_from(defs, sub_rules, env)
}

fn compile_from<D: Borrow<RuleDef>>(
    rules: impl Iterator<Item = Result<D, CompileError>>,
    sub_rules: &IndexMap<String, Vec<RuleDef>>,
    env: &CompileEnv,
) -> Result<RouteProgram, CompileError> {
    if sub_rules.keys().any(String::is_empty) {
        return Err(CompileError::EmptySubRuleName);
    }
    verify_sub_rules(sub_rules).map_err(|err| match err {
        SubRuleError::Cycle(path) => CompileError::SubRuleCycle(path),
        SubRuleError::Unknown {
            source,
            index,
            rule,
        } => Loc {
            section: &sub_rule_section(source),
            index,
            line: &rule.text,
        }
        .unknown_sub_rule(&rule.target),
    })?;
    let mut url_slots = UrlSlots::default();
    let mut rule_sets = Vec::new();
    let mode = CompileMode::Program(&mut url_slots, &mut rule_sets);
    let mut cx = Cx::new(env, mode);
    for (id, name) in sub_rules.keys().enumerate() {
        cx.sub_ids.insert(name, id as u32);
    }
    cx.empty_sub = sub_rules.len() as u32;
    let mut progs = Vec::with_capacity(sub_rules.len() + 2);
    progs.push(compile_list(&mut cx, rules)?);
    for (name, list) in sub_rules {
        let scope = ProgramScope::SubRule(name);
        cx.scope = scope;
        progs.push(compile_list(&mut cx, validated(list, scope))?);
    }
    progs.push(Default::default());
    let Cx {
        targets,
        demands,
        deferred_geo,
        scripts,
        ..
    } = cx;
    let mut classical: Vec<Arc<RuleSetHandle>> = Vec::new();
    for (handle, _, _) in &rule_sets {
        if matches!(handle.declared(), None | Some(Behavior::Classical))
            && !classical.iter().any(|known| Arc::ptr_eq(known, handle))
        {
            classical.push(handle.clone());
        }
    }
    let pass_target = targets
        .iter()
        .position(|name| &**name == "PASS")
        .map(|i| i as u32);
    let mut program = RouteProgram {
        compiled_bytes: 0,
        providers: Arc::downgrade(&env.rule_sets),
        progs: progs.into_boxed_slice(),
        sub_rule_names: sub_rules.keys().map(|name| name.as_str().into()).collect(),
        targets: targets.into_boxed_slice(),
        rule_sets: rule_sets.into_boxed_slice(),
        classical: classical.into_boxed_slice(),
        demands,
        deferred_geo: deferred_geo.into_boxed_slice(),
        scripts: scripts.into_boxed_slice(),
        url_set: url_slots.build().map_err(|err| CompileError::Invalid {
            section: err.section,
            index: err.index,
            line: err.line,
            message: err.message,
        })?,
        pass_target,
        stats_active: std::sync::atomic::AtomicBool::new(false),
        stats: arc_swap::ArcSwapOption::empty(),
        stats_toggle: std::sync::Mutex::new(()),
    };
    program.compiled_bytes = program.compiled_bytes();
    Ok(program)
}

fn rule_target<'a>(
    cx: &Cx<'_>,
    def: &'a RuleDef,
    loc: &Loc<'_>,
) -> Result<Option<(&'a Cond, u32)>, CompileError> {
    let name = &def.target;
    let known = || cx.env.known_target.as_ref().is_none_or(|known| known(name));
    match &def.cond {
        // mihomo lets a top-level SUB-RULE aimed at a proxy fall back to an empty list.
        Cond::SubRule(inner) => {
            resolve_sub_target(cx.sub_ids.get(name.as_str()).copied(), cx.empty_sub, || {
                cx.is_program() && matches!(cx.scope, ProgramScope::Main) && known()
            })
            .map(|id| Some((inner.as_ref(), id)))
            .ok_or_else(|| loc.unknown_sub_rule(name))
        }
        _ if cx.is_program() && !known() => Err(CompileError::UnknownTarget {
            section: loc.section.to_string(),
            index: loc.index,
            line: loc.line.to_string(),
            target: name.clone(),
        }),
        _ => Ok(None),
    }
}

fn url_regex(pattern: &str, loc: &Loc<'_>) -> Result<CompiledUrl, CompileError> {
    let source = regex_source(pattern);
    if let Some(cooked) = delegatable_within_nfa_limit(&source) {
        return Ok(CompiledUrl::Delegated {
            cooked,
            source: source.into_owned(),
        });
    }
    fancy_regex::Regex::new(&source)
        .map(CompiledUrl::Fancy)
        .map_err(|err| loc.invalid(err.to_string()))
}

fn regex(pattern: &str, loc: &Loc<'_>) -> Result<Matcher, CompileError> {
    compile_pattern(pattern, true).map_err(|err| loc.invalid(err.to_string()))
}

fn node_for_def(cx: &mut Cx<'_>, def: &RuleDef, loc: &Loc<'_>) -> Result<Node, CompileError> {
    node_for_cond(cx, &def.cond, def.src, !def.no_resolve && !def.src, loc)
}

fn ip_view(cx: &mut Cx<'_>, src: bool, resolves: bool) {
    if !src {
        cx.demands.ip = true;
        cx.demands.resolve_ip |= resolves;
    }
}

fn wildcard(pattern: &str) -> ProcessMode {
    ProcessMode::Wildcard(lowercase(pattern).as_bytes().into())
}

/// A rule set holds no `SCRIPT`; each script gets one index however many rules name it.
fn script(
    cx: &mut Cx<'_>,
    name: &str,
    resolves: bool,
    loc: &Loc<'_>,
) -> Result<Node, CompileError> {
    if !cx.is_program() {
        return Err(loc.invalid("unsupported rule type on classical rule-set: SCRIPT"));
    }
    let id = match cx.scripts.iter().position(|known| **known == *name) {
        Some(id) => id,
        None => {
            cx.scripts.push(name.into());
            cx.scripts.len() - 1
        }
    };
    Ok(Node::Script {
        id: id as u32,
        resolves,
    })
}

fn node_for_cond(
    cx: &mut Cx<'_>,
    cond: &Cond,
    src: bool,
    resolves: bool,
    loc: &Loc<'_>,
) -> Result<Node, CompileError> {
    Ok(match cond {
        Cond::Match => Node::Match,
        Cond::Domain(_) => {
            cx.demands.domain = true;
            Node::Domain(cond_payload(cond).into())
        }
        Cond::DomainSuffix(_) => {
            cx.demands.domain = true;
            Node::Suffix(cond_payload(cond).into())
        }
        Cond::DomainKeyword(_) => {
            cx.demands.domain = true;
            Node::Keyword(cond_payload(cond).into())
        }
        Cond::DomainWildcard(_) => {
            cx.demands.domain = true;
            Node::Wildcard(cond_payload(cond).into_bytes().into())
        }
        Cond::DomainRegex(p) => {
            cx.demands.domain = true;
            Node::Regex(Box::new(regex(p, loc)?))
        }
        Cond::GeoSite(code) => {
            cx.demands.domain = true;
            let slot = cx.env.geo.site_slot(code).map_err(|err| loc.geo(err))?;
            Node::GeoSite(slot)
        }
        Cond::GeoIp(country) | Cond::SrcGeoIp(country) => {
            let src = src || matches!(cond, Cond::SrcGeoIp(_));
            ip_view(cx, src, resolves && !src);
            let country = country.to_lowercase();
            let (negate, country) = match country.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, country.as_str()),
            };
            let source = if country == "lan" {
                GeoIpSource::Lan
            } else {
                cx.env
                    .geo
                    .ensure(GeoFile::Mmdb)
                    .map_err(|err| loc.geo(err))?;
                GeoIpSource::Mmdb
            };
            Node::GeoIp {
                country: country.into(),
                negate,
                source,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::IpAsn(asn) | Cond::SrcIpAsn(asn) => {
            let src = src || matches!(cond, Cond::SrcIpAsn(_));
            ip_view(cx, src, resolves && !src);
            match cx.env.geo.ensure(GeoFile::Asn) {
                Err(GeoError::Missing { .. }) if cx.is_program() => {
                    if !cx.deferred_geo.contains(&GeoFile::Asn) {
                        cx.deferred_geo.push(GeoFile::Asn);
                    }
                }
                loaded => loaded.map_err(|err| loc.geo(err))?,
            }
            Node::Asn {
                asn: asn.as_str().into(),
                src,
                resolves: resolves && !src,
            }
        }
        Cond::IpCidr(net) | Cond::IpCidr6(net) | Cond::SrcIpCidr(net) => {
            let src = src || matches!(cond, Cond::SrcIpCidr(_));
            ip_view(cx, src, resolves && !src);
            Node::Cidr {
                net: *net,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::IpSuffix(net) | Cond::SrcIpSuffix(net) => {
            let src = src || matches!(cond, Cond::SrcIpSuffix(_));
            ip_view(cx, src, resolves && !src);
            Node::IpSuffix {
                ip: net.addr,
                bits: net.prefix,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::SrcPort(ranges) => port(PortKind::Src, ranges),
        Cond::DstPort(ranges) => port(PortKind::Dst, ranges),
        Cond::InPort(ranges) => port(PortKind::In, ranges),
        Cond::Dscp(ranges) => Node::Dscp(ranges.ranges.as_slice().into()),
        Cond::ProcessName(p) => process(cx, true, ProcessMode::Equal(p.as_str().into())),
        Cond::ProcessPath(p) => process(cx, false, ProcessMode::Equal(p.as_str().into())),
        Cond::ProcessNameRegex(p) => {
            process(cx, true, ProcessMode::Regex(Box::new(regex(p, loc)?)))
        }
        Cond::ProcessPathRegex(p) => {
            process(cx, false, ProcessMode::Regex(Box::new(regex(p, loc)?)))
        }
        Cond::ProcessNameWildcard(p) => process(cx, true, wildcard(p)),
        Cond::ProcessPathWildcard(p) => process(cx, false, wildcard(p)),
        Cond::Network(NetworkKind::Tcp) => Node::Network(Network::Tcp),
        Cond::Network(NetworkKind::Udp) => Node::Network(Network::Udp),
        Cond::Uid(ranges) => {
            cx.demands.process = true;
            Node::Uid(ranges.as_slice().into())
        }
        Cond::InType(items) => Node::InType(in_type_mask(items)),
        Cond::InUser(items) => Node::InUser(items.iter().map(|i| i.as_str().into()).collect()),
        Cond::InName(items) => Node::InName(items.iter().map(|i| i.as_str().into()).collect()),
        Cond::RematchName(items) => {
            Node::RematchName(items.iter().map(|i| i.as_str().into()).collect())
        }
        Cond::UrlRegex(pattern) => {
            cx.demands.http = true;
            Node::Url(cx.add_url_leaf(url_regex(pattern, loc)?, loc)?)
        }
        Cond::UserAgent(pattern) => {
            cx.demands.http = true;
            Node::UserAgent(pattern.as_bytes().into())
        }
        Cond::And(children) => Node::And(children_of(cx, children, loc)?),
        Cond::Or(children) => Node::Or(children_of(cx, children, loc)?),
        Cond::Not(child) => Node::Not(Box::new(node_for_cond(cx, child, false, true, loc)?)),
        Cond::RuleSet(name) => {
            cx.demands.domain = true;
            ip_view(cx, src, resolves && !src);
            let handle = cx.rule_set(name, loc)?;
            cx.use_rule_set((handle.clone(), src, resolves && !src));
            Node::RuleSet {
                handle,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::Flagged {
            cond,
            src: flagged,
            no_resolve,
        } => {
            let src = src || *flagged;
            node_for_cond(cx, cond, src, resolves && !*no_resolve && !src, loc)?
        }
        Cond::SubRule(_) => {
            return Err(loc.invalid("unsupported rule type [SUB-RULE] on logic rule"));
        }
        Cond::Script {
            name,
            requires_resolve: wants,
        } => script(cx, name, *wants, loc)?,
    })
}

fn children_of(
    cx: &mut Cx<'_>,
    children: &[Cond],
    loc: &Loc<'_>,
) -> Result<Box<[Node]>, CompileError> {
    children
        .iter()
        .map(|child| node_for_cond(cx, child, false, true, loc))
        .collect()
}

fn port(kind: PortKind, ranges: &[concord_config::net::PortRange]) -> Node {
    Node::Port {
        kind,
        ranges: ranges.into(),
    }
}

fn process(cx: &mut Cx<'_>, by_name: bool, mode: ProcessMode) -> Node {
    cx.demands.process = true;
    Node::Process { by_name, mode }
}

fn in_type_mask(items: &[String]) -> u32 {
    let mut mask = 0;
    for item in items {
        let upper = item.to_uppercase();
        for kind in InboundKind::ALL {
            let wanted = if upper == "SOCKS" {
                matches!(kind, InboundKind::Socks4 | InboundKind::Socks5)
            } else {
                kind.rule_name() == upper
            };
            if wanted {
                mask |= inbound_bit(kind);
            }
        }
    }
    mask
}
