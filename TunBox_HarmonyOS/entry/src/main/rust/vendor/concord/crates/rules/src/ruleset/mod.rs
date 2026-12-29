//! Rule sets: `domain`, `ipcidr` and `classical` behaviors, their handles and the `.mrs` forms.

mod convert;
mod detect;
mod lines;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use concord_common::cidr::IpCidrSet;
use concord_common::sync::lock;
use concord_common::{Address, FlowMeta, InboundInfo, InboundKind, Network, RouteState};
use concord_config::provider::{RuleBehavior, RuleFormat};

pub use convert::{CompileSetError, CompiledRuleSet, SetInfo, compile_rule_set, dump_mrs};
pub use detect::inspect_rule_set;

use crate::domain_set::{DomainSet, DomainSetBuilder};
use crate::error::FormatError;
use crate::eval::{Ev, EvResult};
use crate::geo::{GeoFile, GeoStore};
use crate::mrs::{self, MrsBehavior, MrsPayload};
use crate::prog::Prog;
use crate::program::{CompileEnv, CompileError, Demands};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Behavior {
    Domain,
    IpCidr,
    Classical,
}

impl Behavior {
    pub fn name(self) -> &'static str {
        match self {
            Behavior::Domain => "domain",
            Behavior::IpCidr => "ipcidr",
            Behavior::Classical => "classical",
        }
    }
}

impl From<RuleBehavior> for Behavior {
    fn from(value: RuleBehavior) -> Self {
        match value {
            RuleBehavior::Domain => Behavior::Domain,
            RuleBehavior::IpCidr => Behavior::IpCidr,
            RuleBehavior::Classical => Behavior::Classical,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    Yaml,
    Text,
    Mrs,
    DomainSet,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Yaml => "yaml",
            Format::Text => "text",
            Format::Mrs => "mrs",
            Format::DomainSet => "domain-set",
        }
    }
}

impl From<RuleFormat> for Format {
    fn from(value: RuleFormat) -> Self {
        match value {
            RuleFormat::Yaml => Format::Yaml,
            RuleFormat::Text => Format::Text,
            RuleFormat::Mrs => Format::Mrs,
            RuleFormat::DomainSet => Format::DomainSet,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RuleSetError {
    #[error("file must have a `payload` field")]
    NoPayload,
    #[error("invalid format")]
    InvalidFormat,
    #[error("{0}")]
    Mrs(
        #[source]
        #[from]
        FormatError,
    ),
}

enum Body {
    Domain(Option<DomainSet>),
    Ip(IpCidrSet),
    Classical {
        prog: Prog,
        heap_bytes: usize,
        demands: Demands,
    },
    /// Bare domains and bare IP ranges in one list; it counts as classical.
    Mixed {
        domains: Option<DomainSet>,
        ips: IpCidrSet,
    },
}

pub struct RuleSet {
    body: Body,
    count: usize,
    /// The format it was read from; `None` before the first load.
    format: Option<Format>,
}

/// The warning to report when the entry is skipped.
fn insert_domain(builder: &mut DomainSetBuilder, entry: &str) -> Option<String> {
    if entry.contains('/') {
        return Some(format!(
            "skip invalid domain from rule provider: invalid domain {entry:?}: slash is not allowed"
        ));
    }
    let err = builder.insert(entry).err()?;
    Some(format!("skip invalid domain from rule provider: {err}"))
}

/// A parsed set and the entries that were skipped.
pub struct ParsedRuleSet {
    pub set: RuleSet,
    pub warnings: Vec<String>,
    /// Geo files whose absence or damage dropped classical entries; fetching them and parsing
    /// again keeps those entries.
    pub geo_faults: Vec<GeoFault>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoFault {
    Missing(GeoFile),
    Invalid(GeoFile),
}

impl GeoFault {
    pub(crate) fn of(err: &CompileError) -> Option<GeoFault> {
        err.missing_geo_file()
            .map(GeoFault::Missing)
            .or_else(|| err.invalid_geo_file().map(GeoFault::Invalid))
    }
}

impl RuleSet {
    fn heap_bytes(&self) -> usize {
        let domains = |set: &Option<DomainSet>| set.as_ref().map_or(0, DomainSet::heap_bytes);
        let ranges = |set: &IpCidrSet| {
            std::mem::size_of_val(set.v4_ranges()) + std::mem::size_of_val(set.v6_ranges())
        };
        match &self.body {
            Body::Domain(set) => domains(set),
            Body::Ip(set) => ranges(set),
            Body::Classical { heap_bytes, .. } => *heap_bytes,
            Body::Mixed { domains: set, ips } => domains(set) + ranges(ips),
        }
    }

    pub fn empty(behavior: Behavior) -> RuleSet {
        let body = match behavior {
            Behavior::Domain => Body::Domain(None),
            Behavior::IpCidr => Body::Ip(IpCidrSet::new()),
            Behavior::Classical => Body::Classical {
                prog: Prog::default(),
                heap_bytes: 0,
                demands: Demands::default(),
            },
        };
        RuleSet {
            body,
            count: 0,
            format: None,
        }
    }

    fn from_mrs(file: mrs::Mrs) -> ParsedRuleSet {
        let body = match file.payload {
            MrsPayload::Domain(set) => Body::Domain(Some(set)),
            MrsPayload::IpCidr(set) => Body::Ip(set),
        };
        ParsedRuleSet {
            set: RuleSet {
                body,
                count: file.count as usize,
                format: None,
            },
            warnings: Vec::new(),
            geo_faults: Vec::new(),
        }
    }

    pub fn format(&self) -> Option<Format> {
        self.format
    }

    pub fn behavior(&self) -> Behavior {
        match self.body {
            Body::Domain(_) => Behavior::Domain,
            Body::Ip(_) => Behavior::IpCidr,
            Body::Classical { .. } | Body::Mixed { .. } => Behavior::Classical,
        }
    }

    pub fn ip_ranges(&self) -> Option<&IpCidrSet> {
        match &self.body {
            Body::Ip(set) => Some(set),
            _ => None,
        }
    }

    /// Entries that were accepted.
    pub fn count(&self) -> usize {
        self.count
    }

    pub(crate) fn demands(&self) -> Demands {
        match &self.body {
            Body::Domain(_) => Demands {
                domain: true,
                ..Demands::default()
            },
            Body::Ip(_) => Demands {
                ip: true,
                resolve_ip: true,
                ..Demands::default()
            },
            Body::Classical { demands, .. } => *demands,
            Body::Mixed { .. } => Demands {
                domain: true,
                ip: true,
                resolve_ip: true,
                ..Demands::default()
            },
        }
    }

    pub fn from_entries(
        behavior: Behavior,
        entries: impl IntoIterator<Item = impl AsRef<str>>,
        env: &CompileEnv,
    ) -> ParsedRuleSet {
        let mut warnings = Vec::new();
        let mut geo_faults = Vec::new();
        let mut count = 0usize;
        let body = match behavior {
            Behavior::Domain => {
                let mut builder = DomainSetBuilder::new();
                for entry in entries {
                    match insert_domain(&mut builder, entry.as_ref()) {
                        Some(warning) => warnings.push(warning),
                        None => count += 1,
                    }
                }
                Body::Domain(builder.build())
            }
            Behavior::IpCidr => {
                let mut set = IpCidrSet::new();
                for entry in entries {
                    let entry = entry.as_ref();
                    if set.add_str(entry) {
                        count += 1;
                    } else {
                        warnings.push(format!("invalid Ipcidr:[{entry}]"));
                    }
                }
                set.merge();
                Body::Ip(set)
            }
            Behavior::Classical => {
                let built = crate::compile::compile_classical(entries, env);
                warnings = built.warnings;
                geo_faults = built.geo_faults;
                count = built.count;
                Body::Classical {
                    heap_bytes: built.prog.heap_bytes(),
                    prog: built.prog,
                    demands: built.demands,
                }
            }
        };
        ParsedRuleSet {
            set: RuleSet {
                body,
                count,
                format: None,
            },
            warnings,
            geo_faults,
        }
    }

    /// Reads rule-set file contents the way a rule provider does, capping `.mrs` uncompressed
    /// expansion at `mrs_inflate_limit`.
    pub fn parse_bounded(
        behavior: Behavior,
        format: Format,
        bytes: &[u8],
        env: &CompileEnv,
        mrs_inflate_limit: u64,
    ) -> Result<ParsedRuleSet, RuleSetError> {
        match format {
            Format::Mrs => {
                let mrs_behavior = match behavior {
                    Behavior::Domain => MrsBehavior::Domain,
                    Behavior::IpCidr => MrsBehavior::IpCidr,
                    Behavior::Classical => return Err(RuleSetError::InvalidFormat),
                };
                let file = mrs::decode_bounded(bytes, mrs_behavior, mrs_inflate_limit)
                    .map_err(RuleSetError::Mrs)?;
                Ok(Self::from_mrs(file))
            }
            Format::Yaml => Ok(Self::from_entries(behavior, lines::yaml_items(bytes)?, env)),
            Format::Text => Ok(Self::from_entries(
                behavior,
                lines::text_items(&String::from_utf8_lossy(bytes)),
                env,
            )),
            Format::DomainSet => Ok(Self::from_entries(
                behavior,
                lines::domain_set_items(&String::from_utf8_lossy(bytes)),
                env,
            )),
        }
    }

    pub(crate) fn matches(&self, ev: &mut Ev<'_>) -> EvResult {
        match &self.body {
            Body::Domain(set) => Ok(set.as_ref().is_some_and(|set| set.has(ev.host))),
            Body::Ip(set) => {
                let ip = ev.dst_ip(true)?;
                Ok(ip.is_some_and(|ip| set.contains(ip)))
            }
            Body::Classical { prog, .. } => prog.any_match(ev),
            Body::Mixed { domains, ips } => {
                if domains.as_ref().is_some_and(|set| set.has(ev.host)) {
                    return Ok(true);
                }
                let ip = ev.dst_ip(true)?;
                Ok(ip.is_some_and(|ip| ips.contains(ip)))
            }
        }
    }

    /// A domain-only query, as `nameserver-policy` and `fake-ip-filter` ask.
    pub fn match_domain(&self, host: &str, geo: &GeoStore) -> bool {
        match &self.body {
            Body::Domain(set) | Body::Mixed { domains: set, .. } => {
                set.as_ref().is_some_and(|set| set.has(host))
            }
            _ => self.query(host, None, geo),
        }
    }

    pub fn match_ip(&self, ip: IpAddr, geo: &GeoStore) -> bool {
        match &self.body {
            Body::Ip(set) | Body::Mixed { ips: set, .. } => set.contains(ip),
            _ => self.query("", Some(ip), geo),
        }
    }

    fn query(&self, host: &str, ip: Option<IpAddr>, geo: &GeoStore) -> bool {
        let src: std::net::SocketAddr = ([0, 0, 0, 0], 0).into();
        let flow = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Inner),
            src,
            dst: Address::Socket(src),
        };
        let state = RouteState {
            host: (!host.is_empty()).then(|| host.into()),
            ip,
            ip_resolved: true,
            process_looked_up: true,
            ..RouteState::default()
        };
        static EMPTY_URLS: crate::runs::UrlSet = crate::runs::UrlSet::empty();
        let mut ev = Ev::new(
            &flow,
            &state,
            geo,
            0,
            0,
            Default::default(),
            &EMPTY_URLS,
            None,
        );
        self.matches(&mut ev).unwrap_or(false)
    }
}

/// A named rule set behind a swap point: programs hold the handle, so an
/// update reaches them without recompiling.
pub struct RuleSetHandle {
    name: Arc<str>,
    /// `None` leaves it to each load's content.
    declared: Option<Behavior>,
    set: ArcSwap<RuleSet>,
    used_for_ip: AtomicBool,
}

impl RuleSetHandle {
    fn new(name: &str, declared: Option<Behavior>) -> Self {
        let empty = RuleSet::empty(declared.unwrap_or(Behavior::Classical));
        RuleSetHandle {
            name: name.into(),
            declared,
            set: ArcSwap::from_pointee(empty),
            used_for_ip: AtomicBool::new(false),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn declared(&self) -> Option<Behavior> {
        self.declared
    }

    pub fn use_for_ip(&self) {
        self.used_for_ip.store(true, Ordering::Relaxed);
    }

    pub fn used_for_ip(&self) -> bool {
        self.used_for_ip.load(Ordering::Relaxed)
    }

    pub fn load(&self) -> Guard<Arc<RuleSet>> {
        self.set.load()
    }

    /// Takes the contents `other` holds now, unless it declared another behavior.
    pub fn take_from(&self, other: &RuleSetHandle) -> bool {
        if other.declared != self.declared {
            return false;
        }
        self.set.store(other.set.load_full());
        true
    }

    /// Replaces the contents. A set of another behavior than the declared one is refused.
    pub fn store(&self, set: RuleSet) -> bool {
        if self
            .declared
            .is_some_and(|declared| declared != set.behavior())
        {
            return false;
        }
        self.set.store(Arc::new(set));
        true
    }

    pub fn count(&self) -> usize {
        self.set.load().count()
    }

    pub fn match_domain(&self, host: &str, geo: &GeoStore) -> bool {
        self.set.load().match_domain(host, geo)
    }

    pub fn match_ip(&self, ip: IpAddr, geo: &GeoStore) -> bool {
        self.set.load().match_ip(ip, geo)
    }
}

#[derive(Default)]
pub struct RuleSetStore {
    handles: Mutex<HashMap<String, Arc<RuleSetHandle>>>,
}

impl RuleSetStore {
    pub fn new() -> Self {
        RuleSetStore::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<RuleSetHandle>>> {
        lock(&self.handles)
    }

    /// The handle for `name`, created empty on first use. A name keeps the behavior it was declared with.
    pub fn declare(&self, name: &str, behavior: impl Into<Option<Behavior>>) -> Arc<RuleSetHandle> {
        let behavior = behavior.into();
        self.lock()
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(RuleSetHandle::new(name, behavior)))
            .clone()
    }

    pub fn get(&self, name: &str) -> Option<Arc<RuleSetHandle>> {
        self.lock().get(name).cloned()
    }

    pub(crate) fn memory_usage(&self) -> Option<(usize, u64)> {
        let sets: Vec<_> = self
            .handles
            .try_lock()
            .ok()?
            .values()
            .map(|handle| handle.set.load_full())
            .collect();
        let mut seen = std::collections::HashSet::new();
        let bytes = sets
            .iter()
            .filter(|set| seen.insert(Arc::as_ptr(set)))
            .try_fold(0u64, |sum, set| sum.checked_add(set.heap_bytes() as u64))?;
        Some((seen.len(), bytes))
    }

    pub fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    pub fn remove(&self, name: &str) -> Option<Arc<RuleSetHandle>> {
        self.lock().remove(name)
    }
}

#[cfg(test)]
mod tests;
