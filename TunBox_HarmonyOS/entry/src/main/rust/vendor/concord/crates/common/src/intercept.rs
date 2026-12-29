use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use crate::conn::ConnRecord;
use crate::serve::ServeFuture;
use crate::{
    Address, BoxStream, ConnStep, ConnTiming, CoreError, FlowMeta, Host, HttpFacts, InboundKind,
};
use async_trait::async_trait;

/// The name a flow is known by, and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowName {
    Unnamed,
    /// The name the client asked for, which rules match and the flow is dialed by.
    Given(Host),
    /// A name read from the flow's first bytes, which rules match in place of `dialed`, the
    /// name the flow is dialed by.
    Sniffed {
        name: Host,
        dialed: Option<Host>,
    },
}

impl FlowName {
    /// From the name a flow is dialed by and the one a sniffer read of it.
    pub fn new(dialed: Option<Host>, sniffed: Option<Host>) -> Self {
        match (sniffed, dialed) {
            (Some(name), dialed) => FlowName::Sniffed { name, dialed },
            (None, Some(host)) => FlowName::Given(host),
            (None, None) => FlowName::Unnamed,
        }
    }

    /// The name rules match.
    pub fn rule(&self) -> Option<&Host> {
        match self {
            FlowName::Unnamed => None,
            FlowName::Given(host) | FlowName::Sniffed { name: host, .. } => Some(host),
        }
    }

    pub fn is_sniffed(&self) -> bool {
        matches!(self, FlowName::Sniffed { .. })
    }

    /// Gives a flow rules see no name for (an empty name is none) `name`, read from its first
    /// bytes; what it is dialed by stays.
    pub fn sniff_unnamed(&mut self, name: &str) {
        match self {
            FlowName::Sniffed { name: rule, .. } if rule.is_empty() => *rule = name.into(),
            FlowName::Unnamed => {
                *self = FlowName::Sniffed {
                    name: name.into(),
                    dialed: None,
                };
            }
            FlowName::Given(host) if host.is_empty() => {
                *self = FlowName::Sniffed {
                    name: name.into(),
                    dialed: None,
                };
            }
            FlowName::Given(_) | FlowName::Sniffed { .. } => {}
        }
    }
}

#[derive(Clone, Debug)]
pub struct InterceptFlow {
    pub meta: FlowMeta,
    pub name: FlowName,
    pub dst_ip: Option<IpAddr>,
    pub port: u16,
    /// The client flow's timing, which the connections dialed for it take as their own.
    pub timing: ConnTiming,
    pub dns_queries: Vec<u64>,
}

impl InterceptFlow {
    /// A flow to `meta.dst` by the name or address it gives, with no DNS history.
    pub fn to_dst(meta: FlowMeta, timing: ConnTiming) -> Self {
        let (name, dst_ip) = match &meta.dst {
            Address::Socket(addr) => (FlowName::Unnamed, Some(addr.ip())),
            Address::Domain(name, _) => (FlowName::Given(name.clone()), None),
        };
        let port = meta.dst.port();
        InterceptFlow {
            meta,
            name,
            dst_ip,
            port,
            timing,
            dns_queries: Vec::new(),
        }
    }

    /// The name rules match, empty for an unnamed flow.
    pub fn domain(&self) -> &str {
        self.name.rule().map_or("", Host::as_str)
    }

    pub fn is_inner(&self) -> bool {
        self.meta.inbound.kind == InboundKind::Inner
    }

    /// The core's own requests and the host's, which are never intercepted.
    pub fn is_own(&self) -> bool {
        self.is_inner() || self.meta.inbound.host
    }

    pub fn retarget(&self, host: &str, port: u16) -> Self {
        let mut meta = self.meta.clone();
        meta.dst = Address::new(host, port);
        InterceptFlow::to_dst(meta, self.timing.clone())
    }
}

#[must_use]
pub enum Offer {
    /// The interceptor consumed the connection and has finished with it.
    Taken,
    /// Run the session in the flow's cancellation scope after releasing its routing snapshot.
    Serve(ServeFuture),
    /// `head` is every byte read from `stream`, to replay ahead of it.
    Declined {
        stream: BoxStream,
        head: bytes::Bytes,
    },
}

#[async_trait]
pub trait ConnInterceptor: Send + Sync {
    async fn offer(&self, flow: &InterceptFlow, stream: BoxStream, head: Vec<u8>) -> Offer;

    fn drop_quic(&self, flow: &InterceptFlow) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnMark {
    Plain,
    Decrypted,
    Refused,
}

/// Dropped without a release, it lists as `ConnMark::Plain`.
pub trait HeldConn: Send + Sync {
    fn conn(&self) -> &Arc<ConnTag>;
    /// `ConnMark::Decrypted` also marks `ConnStep::Decrypted`.
    fn release(&self, mark: ConnMark);
    fn mark(&self, step: ConnStep);
}

pub struct UpstreamRequest {
    pub flow: InterceptFlow,
    /// Keep the connection out of the table until `Upstream::held` is released.
    pub hold: bool,
    /// The request the connection is for, read in the clear, for the HTTP rules.
    pub http: Option<Arc<HttpFacts>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Answered: an HTTP request gets a local reply.
    Reply,
    /// Dropped without an answer.
    Drop,
}

/// A typed, one-shot dial capability produced by [`UpstreamDialer::route`].
#[async_trait]
pub trait RoutePlan: Send + Sync {
    async fn dial(self: Box<Self>, request: UpstreamRequest) -> Result<Upstream, DialFailure>;
}

/// What a decided [`Route`] does when executed: either reject without dialing, or dial via a
/// typed one-shot [`RoutePlan`].
pub enum RouteDecision {
    Reject(Reject),
    Dial(Box<dyn RoutePlan>),
}

/// Where the rules send a request, decided before it is dialed so that connections can
/// be pooled by it.
pub struct Route {
    /// The outbounds the connection leaves through, exit first. Requests with equal
    /// chains may share a connection.
    pub chain: Arc<[Arc<str>]>,
    pub rule: Option<RuleLabel>,
    /// A rule ahead of the deciding one was left undecided for want of the request, so
    /// routing again with it may end elsewhere.
    pub http_pending: bool,
    decision: RouteDecision,
}

impl Route {
    /// Constructs a decided route from an exclusive [`RouteDecision`].
    pub fn new(
        chain: Arc<[Arc<str>]>,
        rule: Option<RuleLabel>,
        http_pending: bool,
        decision: RouteDecision,
    ) -> Route {
        Route {
            chain,
            rule,
            http_pending,
            decision,
        }
    }

    /// Returns the rejection policy if this route rejects, or `None` if it dials.
    pub fn reject_kind(&self) -> Option<Reject> {
        match &self.decision {
            RouteDecision::Reject(reject) => Some(*reject),
            RouteDecision::Dial(_) => None,
        }
    }

    /// Dials this decided route once; a rejecting route fails without dialing.
    pub async fn dial(self, request: UpstreamRequest) -> Result<Upstream, DialFailure> {
        let Route {
            chain,
            rule,
            decision,
            ..
        } = self;
        match decision {
            RouteDecision::Reject(_) => Err(DialFailure {
                chain: chain.to_vec(),
                rule,
                error: CoreError::Rejected("rejected by the rules".to_string()).into(),
            }),
            RouteDecision::Dial(plan) => plan.dial(request).await,
        }
    }
}

pub struct Upstream {
    pub stream: BoxStream,
    pub conn: Option<Arc<ConnTag>>,
    pub held: Option<Arc<dyn HeldConn>>,
}

/// The connection a request went out on, kept with the request after the connection is gone.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConnTag {
    pub id: String,
    /// The number `connection.watch` lists it by.
    pub seq: u64,
    pub uid: Option<u32>,
    pub process: String,
    pub process_path: String,
}

impl ConnTag {
    pub fn of(record: &ConnRecord) -> Arc<Self> {
        Arc::new(ConnTag {
            id: record.id.clone(),
            seq: record.seq,
            uid: record.meta.uid,
            process: record.meta.process.clone(),
            process_path: record.meta.process_path.clone(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct RuleLabel {
    pub name: Arc<str>,
    pub payload: Arc<str>,
    /// Its position in the main rule list, as `ConnRecord::rule_index`.
    pub index: Option<u32>,
}

#[derive(Debug)]
pub struct DialFailure {
    pub chain: Vec<Arc<str>>,
    pub rule: Option<RuleLabel>,
    pub error: io::Error,
}

impl From<io::Error> for DialFailure {
    fn from(error: io::Error) -> Self {
        DialFailure {
            chain: Vec::new(),
            rule: None,
            error,
        }
    }
}

#[async_trait]
pub trait UpstreamDialer: Send + Sync {
    async fn route(&self, request: &UpstreamRequest) -> Result<Route, DialFailure>;

    async fn dial(&self, request: UpstreamRequest) -> Result<Upstream, DialFailure> {
        let route = self.route(&request).await?;
        route.dial(request).await
    }

    /// The rules `flow` is routed by read HTTP requests, so each of its requests needs a
    /// route of its own.
    fn reads_http(&self, _flow: &InterceptFlow) -> bool {
        false
    }

    /// Lists a closed `mitm` connection for a request that went out on none of its own.
    fn record_closed(
        &self,
        flow: &InterceptFlow,
        chain: &[Arc<str>],
        rule: Option<&RuleLabel>,
    ) -> Option<Arc<ConnTag>>;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{InboundInfo, Network, io_error};

    struct CountingPlan(Arc<AtomicUsize>);

    #[async_trait]
    impl RoutePlan for CountingPlan {
        async fn dial(self: Box<Self>, _request: UpstreamRequest) -> Result<Upstream, DialFailure> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(io_error("dialed-typed-plan").into())
        }
    }

    fn dummy_request() -> UpstreamRequest {
        UpstreamRequest {
            flow: InterceptFlow {
                meta: FlowMeta {
                    network: Network::Tcp,
                    inbound: InboundInfo::new(InboundKind::Http),
                    src: "127.0.0.1:12345".parse().unwrap(),
                    dst: Address::new("example.test", 443),
                    dscp: 0,
                },
                name: FlowName::Given("example.test".into()),
                dst_ip: None,
                port: 443,
                timing: ConnTiming::default(),
                dns_queries: Vec::new(),
            },
            hold: false,
            http: None,
        }
    }

    #[tokio::test]
    async fn route_decision_dials_typed_plan_and_distinguishes_reject_kinds() {
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Dial route exposes reject_kind() == None and invokes its typed RoutePlan directly.
        let route = Route::new(
            Arc::from([Arc::from("DIRECT")]),
            None,
            false,
            RouteDecision::Dial(Box::new(CountingPlan(Arc::clone(&calls)))),
        );
        assert_eq!(route.reject_kind(), None);
        let err = route
            .dial(dummy_request())
            .await
            .err()
            .expect("plan returns sentinel error");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(err.error.to_string().contains("dialed-typed-plan"));

        // 2. Reject routes preserve Reply vs Drop via reject_kind() and fail with Rejected.
        for reject in [Reject::Reply, Reject::Drop] {
            let route = Route::new(
                Arc::from([Arc::from("REJECT")]),
                None,
                false,
                RouteDecision::Reject(reject),
            );
            assert_eq!(route.reject_kind(), Some(reject));
            let err = route
                .dial(dummy_request())
                .await
                .err()
                .expect("rejecting route must fail");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(err.error.to_string().contains("rejected by the rules"));
        }
    }

    #[test]
    fn only_a_flow_without_a_name_takes_a_sniffed_one() {
        let host = |name: &str| Host::from(name);
        let sniffed = |name: &str, dialed: Option<&str>| FlowName::Sniffed {
            name: host(name),
            dialed: dialed.map(host),
        };
        let cases = [
            (FlowName::Unnamed, sniffed("c.test", None)),
            (FlowName::Given(host("")), sniffed("c.test", None)),
            (
                sniffed("", Some("a.test")),
                sniffed("c.test", Some("a.test")),
            ),
            (
                FlowName::Given(host("a.test")),
                FlowName::Given(host("a.test")),
            ),
            (sniffed("b.test", None), sniffed("b.test", None)),
        ];
        for (before, after) in cases {
            let mut name = before.clone();
            name.sniff_unnamed("c.test");
            assert_eq!(name, after, "from {before:?}");
        }
    }
}
