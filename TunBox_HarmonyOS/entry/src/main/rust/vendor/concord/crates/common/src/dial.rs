use std::sync::Arc;

/// One step in the resolution path inherited by nested dials.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum DnsHop {
    Outbound(Arc<str>),
    Listener(Arc<str>),
}

tokio::task_local! {
    /// A pooled dial starts a fresh `DialCx`, so loops across pools need the enclosing nodes.
    pub static POOL_DIALS: Vec<Arc<str>>;
    /// Nodes whose mux sessions the current dial is establishing.
    pub static MUX_DIALS: Vec<Arc<str>>;
    /// The DNS path across a node’s own lookups.
    pub static THROUGH: Arc<[DnsHop]>;
}

/// Capture before publishing a shared dial. Any waiter can poll it, including the first poll.
pub fn inherit<F: Future>(dial: F) -> impl Future<Output = F::Output> {
    let dial = POOL_DIALS.scope(POOL_DIALS.try_with(Clone::clone).unwrap_or_default(), dial);
    let dial = MUX_DIALS.scope(MUX_DIALS.try_with(Clone::clone).unwrap_or_default(), dial);
    let dial = THROUGH.scope(THROUGH.try_with(Arc::clone).unwrap_or_default(), dial);
    crate::query_trail::on_trail(dial)
}
