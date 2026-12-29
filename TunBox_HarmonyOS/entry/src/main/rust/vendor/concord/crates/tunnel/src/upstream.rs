use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use concord_common::{ConnRecord, ConnStep, OutboundKind, io_error};

use crate::flow::FlowState;
use crate::intercept::{
    ConnMark, ConnTag, DialFailure, HeldConn, InterceptFlow, Reject, Route, RouteDecision,
    RoutePlan, RuleLabel, Upstream, UpstreamDialer, UpstreamRequest,
};
use crate::route::Decision;
use crate::runtime::{Inner, Runtime};
use crate::table::{ConnTable, Tracked};
use crate::tcp::{FailedDial, MeteredStream, dial_decided, record_of, route_traced};

/// `dialMITM`. It holds the tunnel weakly, because the tunnel's interceptor holds this.
pub(crate) struct TunnelUpstream {
    pub inner: Weak<Inner>,
}

fn label_of(decision: &Decision) -> Option<RuleLabel> {
    decision.rule.as_ref().map(|rule| RuleLabel {
        name: rule.type_name.clone(),
        payload: rule.payload.clone(),
        index: rule.index,
    })
}

impl From<FailedDial> for DialFailure {
    fn from(failed: FailedDial) -> Self {
        let outermost = failed
            .decision
            .as_ref()
            .and_then(|decision| decision.chain.last().cloned());
        DialFailure {
            chain: outermost.into_iter().collect(),
            rule: failed.decision.as_deref().and_then(label_of),
            error: failed.error,
        }
    }
}

struct Held {
    table: Arc<ConnTable>,
    tracked: Arc<Tracked>,
    conn: Arc<ConnTag>,
    released: AtomicBool,
    closes: u64,
}

impl Held {
    fn close_if_all_closed(&self) {
        if self.table.closes() != self.closes {
            self.tracked.record.close();
        }
    }
}

impl HeldConn for Held {
    fn conn(&self) -> &Arc<ConnTag> {
        &self.conn
    }

    fn release(&self, mark: ConnMark) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        match mark {
            ConnMark::Plain => {}
            ConnMark::Decrypted => {
                self.tracked.record.timing.mark(ConnStep::Decrypted);
                self.tracked.record.mitm.store(true, Ordering::Relaxed);
            }
            ConnMark::Refused => self
                .tracked
                .record
                .mitm_refused
                .store(true, Ordering::Relaxed),
        }
        self.close_if_all_closed();
        self.table.list(&self.tracked);
        self.close_if_all_closed();
    }

    fn mark(&self, step: ConnStep) {
        self.tracked.record.timing.mark(step);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release(ConnMark::Plain);
    }
}

/// What [TunnelUpstream::route] decided, kept for the dial.
struct Plan {
    inner: Weak<Inner>,
    flow: FlowState,
    decision: Decision,
    runtime: Arc<Runtime>,
    closes: u64,
}

#[async_trait]
impl RoutePlan for Plan {
    async fn dial(self: Box<Self>, request: UpstreamRequest) -> Result<Upstream, DialFailure> {
        let Plan {
            inner,
            mut flow,
            decision,
            runtime,
            closes,
        } = *self;
        let inner = inner
            .upgrade()
            .ok_or_else(|| io_error("the tunnel is gone"))?;
        let (remote, decision, _) = dial_decided(&inner, &runtime, &mut flow, decision).await?;
        tracing::info!("{}", decision.match_text(&flow, &runtime.live()));
        let record = record_of(&flow, &decision, &remote);
        let all_closed = || DialFailure {
            chain: decision.chain.to_vec(),
            rule: label_of(&decision),
            error: io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "every connection was closed while this one was dialing",
            ),
        };
        if request.hold {
            if inner.table.closes() != closes {
                return Err(all_closed());
            }
            let conn = ConnTag::of(&record);
            let registration = inner.table.prepare(record, 0);
            let held = Held {
                table: inner.table.clone(),
                tracked: registration.tracked().clone(),
                conn,
                released: AtomicBool::new(false),
                closes,
            };
            return Ok(Upstream {
                stream: Box::new(MeteredStream::new(remote, registration)),
                conn: None,
                held: Some(Arc::new(held)),
            });
        }
        record.mitm.store(true, Ordering::Relaxed);
        let conn = ConnTag::of(&record);
        let Some(registration) = inner.table.register_since(record, closes) else {
            return Err(all_closed());
        };
        Ok(Upstream {
            stream: Box::new(MeteredStream::new(remote, registration)),
            conn: Some(conn),
            held: None,
        })
    }
}

#[async_trait]
impl UpstreamDialer for TunnelUpstream {
    async fn route(&self, request: &UpstreamRequest) -> Result<Route, DialFailure> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| io_error("the tunnel is gone"))?;
        let closes = inner.table.closes();
        let runtime = inner
            .runtime_for(request.flow.meta.inbound.kind)
            .ok_or_else(|| io_error("the core is not running"))?;
        let mut flow = FlowState::of_intercept(&request.flow);
        flow.http = request.http.clone();
        let decision = route_traced(&runtime, &mut flow, &runtime.live()).await?;
        let chain = Arc::from(decision.chain.clone());
        let rule = label_of(&decision);
        let http_pending = decision.http_pending;
        let decision = match decision.leaf.info().kind {
            OutboundKind::Reject => RouteDecision::Reject(Reject::Reply),
            OutboundKind::RejectDrop => RouteDecision::Reject(Reject::Drop),
            _ => RouteDecision::Dial(Box::new(Plan {
                inner: self.inner.clone(),
                flow,
                decision,
                runtime,
                closes,
            })),
        };
        Ok(Route::new(chain, rule, http_pending, decision))
    }

    fn reads_http(&self, flow: &InterceptFlow) -> bool {
        self.inner
            .upgrade()
            .and_then(|inner| inner.runtime_for(flow.meta.inbound.kind))
            .is_some_and(|runtime| runtime.program.reads_http())
    }

    fn record_closed(
        &self,
        flow: &InterceptFlow,
        chain: &[Arc<str>],
        rule: Option<&RuleLabel>,
    ) -> Option<Arc<ConnTag>> {
        let inner = self.inner.upgrade()?;
        let meta = FlowState::of_intercept(flow).conn_meta(String::new());
        let (name, payload) = match rule {
            Some(rule) => (rule.name.clone(), rule.payload.clone()),
            None => (Arc::from(""), Arc::from("")),
        };
        let mut record = ConnRecord::new(meta, chain.into(), Box::new([]), name, payload, false, 0);
        record.rule_index = rule.and_then(|rule| rule.index);
        record.timing = flow.timing.clone();
        let record = Arc::new(record);
        record.mitm.store(true, Ordering::Relaxed);
        let conn = ConnTag::of(&record);
        drop(inner.table.register(record, 0));
        Some(conn)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::sync::lock;
    use concord_common::{Address, BoxStream, FlowMeta, InboundInfo, InboundKind, NullSink};
    use concord_net::LoopbackGuard;
    use tokio::io::AsyncWriteExt as _;

    use crate::intercept::{
        ConnInterceptor, InterceptFlow, Offer, UpstreamDialer, UpstreamRequest,
    };
    use crate::runtime::Tunnel;
    use crate::sniff::testkit::{always, make_client_hello, make_tls_records};
    use crate::sniff::{Dispatcher, DispatcherConfig, SnifferEntry, SnifferKind};
    use crate::table::ConnTable;
    use crate::udp::tests::lifecycle::{GateOutbound, test_runtime_with_profile};

    struct Dials(Arc<dyn UpstreamDialer>);

    #[async_trait::async_trait]
    impl ConnInterceptor for Dials {
        async fn offer(&self, flow: &InterceptFlow, _stream: BoxStream, _head: Vec<u8>) -> Offer {
            let request = UpstreamRequest {
                flow: flow.clone(),
                hold: false,
                http: None,
            };
            let _ = self.0.dial(request).await;
            Offer::Taken
        }

        fn drop_quic(&self, _flow: &InterceptFlow) -> bool {
            false
        }
    }

    async fn dialed_for(dst: Address, override_dest: bool) -> Vec<Address> {
        let tunnel = Tunnel::with_udp_flows(
            ConnTable::new(Arc::new(NullSink), crate::test_tasks()),
            LoopbackGuard::new(false),
            crate::test_tasks(),
            None,
        );
        let outbound = GateOutbound::arc(false, []);
        let sniffer = Dispatcher::new(DispatcherConfig {
            enable: true,
            sniffers: vec![SnifferEntry {
                kind: SnifferKind::Tls,
                ports: Vec::new(),
                override_dest,
            }],
            force_domain: dst.domain().map(|_| always()).into_iter().collect(),
            parse_pure_ip: true,
            ..Default::default()
        });
        let _runtime = test_runtime_with_profile(
            &tunnel,
            tunnel.inner(),
            outbound.clone(),
            sniffer,
            crate::udp::tests::lifecycle::profile_of("{}"),
        );
        tunnel.set_interceptor(Arc::new(Dials(tunnel.upstream_dialer())));
        let meta = FlowMeta {
            dscp: 0,
            network: concord_common::Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: "10.0.0.1:40000".parse().unwrap(),
            dst,
        };
        let (mut client, far) = tokio::io::duplex(4096);
        let hello = make_tls_records(&make_client_hello("sniffed.example", 0), &[]);
        client.write_all(&hello).await.unwrap();
        crate::tcp::handle(tunnel.inner().clone(), meta, Box::new(far), None, None).await;
        lock(&outbound.targets).clone()
    }

    #[tokio::test]
    async fn an_intercepted_address_is_dialed_by_the_name_that_overrode_it() {
        assert_eq!(
            dialed_for(Address::new("203.0.113.7", 443), true).await,
            [Address::new("sniffed.example", 443)]
        );
    }

    #[tokio::test]
    async fn an_intercepted_name_is_replaced_by_the_name_that_overrode_it() {
        assert_eq!(
            dialed_for(Address::new("named.example", 443), true).await,
            [Address::new("sniffed.example", 443)]
        );
    }

    #[tokio::test]
    async fn an_intercepted_flow_keeps_its_destination_without_an_override() {
        for dst in ["203.0.113.7", "named.example"] {
            let dst = Address::new(dst, 443);
            assert_eq!(dialed_for(dst.clone(), false).await, [dst]);
        }
    }
}
