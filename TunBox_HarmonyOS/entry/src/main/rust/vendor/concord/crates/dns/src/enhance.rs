use std::io;
use std::net::IpAddr;
use std::sync::Mutex;

use concord_common::dial::DnsHop;
use concord_common::query_trail::traced;
use concord_common::scripts::DnsScriptAnswer;
use concord_common::sync::lock;
use concord_common::{DnsMode, Host, Initiator};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::RecordType;

use crate::dialer::{Cx, passing, through};
use crate::engine::Resolver;
use crate::fakeip::FakeIpPool;
use crate::hosts::{HostLookup, HostValue};
use crate::lru::LruCache;
use crate::matchers::Skipper;
use crate::msg;
use crate::resolver::Asked;
use std::sync::Arc;

const MAPPING_SIZE: usize = 4096;
const FAKE_RECORD_TTL: u32 = 600;
const HOSTS_TTL: u32 = 10;

/// The name each answered address was asked for, and the record that answered it.
type Mapping = LruCache<IpAddr, (Host, Option<u64>)>;

/// What fake-ip and redir-host add on top of the plain resolver: the pools, the
/// address-to-name memory the tunnel reads, and the filter.
pub(crate) struct Enhancer {
    pub mode: DnsMode,
    pub pool4: Option<Arc<FakeIpPool>>,
    pub pool6: Option<Arc<FakeIpPool>>,
    pub skipper: Option<Skipper>,
    pub fake_ttl: u32,
    pub mapping: Option<Mutex<Mapping>>,
    pub use_hosts: bool,
    pub ipv6: bool,
}

impl Enhancer {
    pub(crate) fn plain(use_hosts: bool, ipv6: bool) -> Self {
        Enhancer {
            mode: DnsMode::Normal,
            pool4: None,
            pool6: None,
            skipper: None,
            fake_ttl: 1,
            mapping: None,
            use_hosts,
            ipv6,
        }
    }

    pub(crate) fn with_mapping(mut self) -> Self {
        self.mapping = Some(Mutex::new(LruCache::new(MAPPING_SIZE)));
        self
    }

    pub(crate) fn insert_mapping(&self, ip: IpAddr, host: &str, query: Option<u64>) {
        self.insert_mappings([ip], host, query);
    }

    fn insert_mappings(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
        host: &str,
        query: Option<u64>,
    ) {
        if let Some(mapping) = &self.mapping {
            let mut mapping = lock(mapping);
            for ip in ips {
                mapping.insert(ip, (Host::from(host), query));
            }
        }
    }

    pub(crate) fn fake_ip_enabled(&self) -> bool {
        self.mode == DnsMode::FakeIp
    }

    pub(crate) fn pools(&self) -> impl Iterator<Item = &FakeIpPool> {
        self.pool4.iter().chain(self.pool6.iter()).map(Arc::as_ref)
    }

    /// Returns the pools of this one that `old` handed nothing to.
    pub(crate) fn patch_from(&self, old: &Enhancer) -> Vec<&FakeIpPool> {
        if let (Some(mine), Some(theirs)) = (&self.mapping, &old.mapping)
            && !std::ptr::eq(mine, theirs)
        {
            let mut mine = lock(mine);
            let theirs = lock(theirs);
            for (ip, entry) in theirs.entries_oldest_first() {
                mine.insert(ip, entry.clone());
            }
        }
        [(&self.pool4, &old.pool4), (&self.pool6, &old.pool6)]
            .into_iter()
            .filter_map(|(mine, theirs)| {
                let mine = mine.as_deref()?;
                let took = theirs.as_deref().is_some_and(|theirs| mine.adopt(theirs));
                (!took).then_some(mine)
            })
            .collect()
    }
}

enum HostAnswer {
    Alias(Alias),
    Value(HostValue),
    Miss,
}

impl HostLookup<'_> {
    fn answer(&self, query: &Query) -> HostAnswer {
        let want_domain = !matches!(query.query_type, RecordType::A | RecordType::AAAA);
        match self.search(want_domain) {
            (Some(record), false) if record.is_domain => HostAnswer::Alias(Alias(record.domain)),
            (Some(record), true) => HostAnswer::Value(record),
            _ => HostAnswer::Miss,
        }
    }
}

struct Alias(String);

impl Alias {
    fn rewrite(&self, asked: &Asked<'_>) -> Asked<'static> {
        match msg::fqdn_name(&self.0) {
            Some(name) => asked.renamed(name),
            None => asked.to_owned(),
        }
    }

    fn restore(&self, asked: &Asked<'_>, mut resp: Message) -> Message {
        let req = asked.message();
        resp.metadata.id = req.metadata.id;
        resp.queries.clone_from(&req.queries);
        if let Some(cname) = msg::cname_record(&asked.query().name, HOSTS_TTL, &self.0) {
            resp.answers.insert(0, cname);
        }
        resp
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Origin {
    Listener(Initiator),
    Upstream(Cx),
}

impl Resolver {
    /// The server-side handler chain of mihomo: hosts, mesh, fake-ip, mapping, then
    /// the resolver.
    pub(crate) async fn serve(&self, req: &Message, origin: Origin) -> io::Result<Message> {
        let asked = Asked::of(req)?;
        let query = asked.query();
        let hosted = self.enhancer.use_hosts && msg::is_ip_request(query);
        let host = if hosted || self.enhancer.mode != DnsMode::Normal {
            msg::query_domain(query)
        } else {
            String::new()
        };
        if !hosted {
            return self.serve_past_hosts(&asked, &host, origin).await;
        }
        let lookup = self.hosts.lookup(&host);
        if let Origin::Listener(initiator) = origin
            && let Some(script) = lookup.script()
        {
            // Boxed, as is the mesh below: neither should size the future of every query.
            let answer = Box::pin(self.script_reply(script, &host, &asked, initiator)).await?;
            if let Some(resp) = answer {
                return Ok(resp);
            }
        }
        match lookup.answer(query) {
            HostAnswer::Alias(alias) => {
                let rewritten = alias.rewrite(&asked);
                let host = msg::query_domain(rewritten.query());
                let resp = self.serve_past_hosts(&rewritten, &host, origin).await?;
                return Ok(alias.restore(&asked, resp));
            }
            HostAnswer::Value(record) => {
                let map = matches!(origin, Origin::Listener(_)).then_some(host.as_str());
                if let Some(resp) = self.hosts_reply(&asked, map, &record) {
                    return Ok(resp);
                }
            }
            HostAnswer::Miss => {}
        }
        self.serve_past_hosts(&asked, &host, origin).await
    }

    /// `None` when the script leaves the question to the rest of the chain.
    async fn script_reply(
        &self,
        script: &Arc<str>,
        host: &str,
        asked: &Asked<'_>,
        initiator: Initiator,
    ) -> io::Result<Option<Message>> {
        let req = asked.message();
        let query = asked.query();
        if let Some(mut resp) = self.scripts.kept_reply(script, host, query.query_type) {
            resp.metadata.id = req.metadata.id;
            resp.queries = req.queries.clone();
            return Ok(Some(resp));
        }
        let generation = self.scripts.generation();
        let mut resp = msg::empty_answer(req);
        match self.scripts.answer(script, host).await {
            DnsScriptAnswer::Addresses { ips, ttl } => {
                let ttl = ttl.map_or(HOSTS_TTL, |ttl| {
                    u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX)
                });
                self.push_ips(&mut resp, query, Some(host), &ips, ttl);
            }
            DnsScriptAnswer::Servers(servers) => {
                resp = self
                    .ask_script_servers(script, host, generation, &servers, req, initiator)
                    .await?;
            }
            DnsScriptAnswer::Resolve => return Ok(None),
        }
        Ok(Some(resp))
    }

    fn hosts_reply(
        &self,
        asked: &Asked<'_>,
        host: Option<&str>,
        record: &HostValue,
    ) -> Option<Message> {
        let query = asked.query();
        let mut resp = msg::empty_answer(asked.message());
        match query.query_type {
            RecordType::A | RecordType::AAAA => {
                self.push_ips(&mut resp, query, host, &record.ips, HOSTS_TTL);
            }
            RecordType::CNAME => {
                if let Some(cname) = msg::cname_record(&query.name, HOSTS_TTL, &record.domain) {
                    resp.answers.insert(0, cname);
                }
            }
            _ => return None,
        }
        Some(resp)
    }

    fn push_ips(
        &self,
        resp: &mut Message,
        query: &Query,
        host: Option<&str>,
        ips: &[IpAddr],
        ttl: u32,
    ) {
        for ip in ips {
            match (ip, query.query_type) {
                (IpAddr::V4(v4), RecordType::A) => {
                    resp.answers.push(msg::a_record(&query.name, ttl, *v4));
                }
                (IpAddr::V6(v6), RecordType::AAAA) => {
                    resp.answers.push(msg::aaaa_record(&query.name, ttl, *v6));
                }
                _ => continue,
            }
            if let Some(host) = host {
                self.enhancer.insert_mapping(*ip, host, None);
            }
        }
    }

    /// `host` is the asked name when the mode keeps names, and unread otherwise.
    async fn serve_past_hosts(
        &self,
        asked: &Asked<'_>,
        host: &str,
        origin: Origin,
    ) -> io::Result<Message> {
        let Origin::Listener(initiator) = origin else {
            return self.resolve_asked(asked, origin).await;
        };
        if self.mesh.is_some()
            && let Some(answer) = Box::pin(self.mesh_answer(asked.message())).await
        {
            return answer;
        }
        let en = &self.enhancer;
        let mut strip_hints = false;
        if en.mode == DnsMode::FakeIp {
            if en
                .skipper
                .as_ref()
                .is_some_and(|skipper| skipper.should_skip(host))
            {
                strip_hints = matches!(
                    asked.query().query_type,
                    RecordType::HTTPS | RecordType::SVCB
                );
            } else if let Some(resp) = self.fake_reply(asked, host) {
                return Ok(resp);
            }
        }
        let mut resp = if en.mode == DnsMode::Normal {
            self.resolve_asked(asked, origin).await?
        } else {
            self.resolve_mapped(asked, host, initiator).await?
        };
        if strip_hints {
            msg::strip_ip_hints(&mut resp);
        }
        Ok(resp)
    }

    /// `None` for a record type fake-ip does not answer.
    fn fake_reply(&self, asked: &Asked<'_>, host: &str) -> Option<Message> {
        let en = &self.enhancer;
        let query = asked.query();
        let req = asked.message();
        let record = match query.query_type {
            RecordType::A => {
                let Some(IpAddr::V4(ip)) = en.pool4.as_ref().and_then(|pool| pool.lookup(host))
                else {
                    return Some(msg::empty_answer(req));
                };
                msg::a_record(&query.name, FAKE_RECORD_TTL, ip)
            }
            RecordType::AAAA => {
                let Some(IpAddr::V6(ip)) = en.pool6.as_ref().and_then(|pool| pool.lookup(host))
                else {
                    return Some(msg::empty_answer(req));
                };
                msg::aaaa_record(&query.name, FAKE_RECORD_TTL, ip)
            }
            RecordType::SVCB | RecordType::HTTPS => return Some(msg::empty_answer(req)),
            _ => return None,
        };
        let mut resp = msg::empty_answer(req);
        resp.answers.push(record);
        msg::set_msg_ttl(&mut resp, en.fake_ttl);
        Some(resp)
    }

    async fn resolve_mapped(
        &self,
        asked: &Asked<'_>,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<Message> {
        let (resp, queries) = traced(self.resolve_asked(asked, Origin::Listener(initiator))).await;
        let resp = resp?;
        if msg::is_ip_request(asked.query()) {
            let ips = msg::ips_in(&resp).filter(|ip| concord_platform::is_global_unicast(*ip));
            self.enhancer
                .insert_mappings(ips, host, queries.last().copied());
        }
        Ok(resp)
    }

    async fn resolve_asked(&self, asked: &Asked<'_>, origin: Origin) -> io::Result<Message> {
        let req = asked.message();
        let qtype = asked.query().query_type;
        if !self.enhancer.ipv6 && qtype == RecordType::AAAA {
            return Ok(msg::empty_answer(req));
        }
        let mut resp = match origin {
            Origin::Listener(initiator) => self.main.exchange_asked(asked, initiator).await?,
            Origin::Upstream(cx) => {
                // The caller owns the flight and deadline. Rejoining it would wait on ourselves.
                let hop = DnsHop::Listener(Arc::from(msg::cache_key(asked.query())));
                if through().contains(&hop) {
                    return Err(io::Error::other("DNS upstream points back to dns.listen"));
                }
                passing(hop, self.main.run_query(asked, cx)).await?.msg
            }
        };
        let rcode = resp.metadata.response_code;
        msg::set_reply(&mut resp, req, rcode);
        resp.metadata.authoritative = true;
        if !self.enhancer.ipv6 && matches!(qtype, RecordType::HTTPS | RecordType::SVCB) {
            msg::strip_ipv6_hints(&mut resp);
        }
        Ok(resp)
    }

    pub(crate) async fn answer(&self, req: &Message, initiator: Initiator) -> Message {
        match self.serve(req, Origin::Listener(initiator)).await {
            Ok(mut resp) => {
                msg::echo_edns(req, &mut resp);
                resp
            }
            Err(err) => {
                tracing::debug!("[DNS Server] exchange failed: {err}");
                let mut resp = msg::error_reply(req, ResponseCode::ServFail);
                msg::echo_edns(req, &mut resp);
                resp
            }
        }
    }

    pub(crate) fn host_for(&self, ip: IpAddr) -> Option<(Host, Option<u64>)> {
        if let Some(host) = self.fake_ip_host(ip) {
            return Some((host, None));
        }
        let mapping = self.enhancer.mapping.as_ref()?;
        let mut mapping = lock(mapping);
        mapping.get(&ip).map(|(host, query)| (host.clone(), *query))
    }

    pub(crate) fn fake_ip_host(&self, ip: IpAddr) -> Option<Host> {
        self.enhancer.pools().find_map(|pool| pool.name_of(ip))
    }
}
