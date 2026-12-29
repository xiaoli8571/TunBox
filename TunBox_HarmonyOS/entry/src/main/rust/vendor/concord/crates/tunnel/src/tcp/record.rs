use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::{BoxStream, ConnFailure, ConnMeta, ConnRecord};

use crate::flow::FlowState;
use crate::route::Decision;

pub(crate) fn record_of(
    flow: &FlowState,
    decision: &Decision,
    remote: &BoxStream,
) -> Arc<ConnRecord> {
    let info = decision.leaf.info();
    let destination = match remote.peer_addr() {
        Some(addr) => addr.ip().to_string(),
        None => server_host(&info.addr),
    };
    new_record(flow, decision, destination, None)
}

/// A connection that never carried traffic, listed to say why its dial failed.
pub(crate) fn failed_record(
    flow: &FlowState,
    decision: &Decision,
    error: &io::Error,
) -> Arc<ConnRecord> {
    let destination = server_host(&decision.leaf.info().addr);
    let record = new_record(flow, decision, destination, None);
    let _ = record.failure.set(ConnFailure::of(error));
    record
}

pub(crate) fn new_record(
    flow: &FlowState,
    decision: &Decision,
    remote_destination: String,
    dst_ip: Option<IpAddr>,
) -> Arc<ConnRecord> {
    let (rule, payload) = match &decision.rule {
        Some(rule) => (rule.type_name.clone(), rule.payload.clone()),
        None => (Arc::from(""), Arc::from("")),
    };
    let meta = ConnMeta {
        dst_ip: dst_ip.or(decision.claimed_ip()).or(flow.dst_ip),
        ..flow.conn_meta(remote_destination)
    };
    let mut record = ConnRecord::new(
        meta,
        decision.chain.clone(),
        decision.provider_chain.clone(),
        rule,
        payload,
        decision.counts_direct(),
        0,
    );
    record.rule_index = decision.rule.as_ref().and_then(|rule| rule.index);
    record.timing = flow.timing.clone();
    record.dns_queries = flow.dns_queries.clone().into();
    Arc::new(record)
}

pub(crate) fn server_host(addr: &str) -> String {
    concord_common::addr::split_host_port(addr)
        .map(|(host, _)| host.to_string())
        .unwrap_or_default()
}
