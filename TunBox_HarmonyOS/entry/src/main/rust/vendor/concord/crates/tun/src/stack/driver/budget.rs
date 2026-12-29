use std::io;
use std::num::NonZeroUsize;

use concord_netstack::{MIN_FLOW_CAPACITY, POOL_LIMIT, POOL_LIMIT_MIN, StackConfig};

use crate::StackLimits;
use crate::options::UDP_FLOWS;

/// What one device queue's stack may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct QueueBudget {
    pub tcp_flows: usize,
    pub udp_flows: usize,
    pub pool_chunks: usize,
}

impl QueueBudget {
    /// One budget for each of `count` queues. A total the host set is divided by quotient and
    /// remainder, as sing-tun divides its NAT tables (`stack_go.go:117-126`), so the queues add up
    /// to it. A total it left unset is the stack's own, with the per-queue floors.
    pub fn split(limits: &StackLimits, count: usize) -> io::Result<Vec<QueueBudget>> {
        let tcp = admitting("TCP", limits.tcp_flows, count)?;
        let udp = admitting("UDP", limits.udp_flows, count)?.unwrap_or(UDP_FLOWS);
        let own_tcp = StackConfig::default().max_connections;
        let share = |total: usize, index: usize| total / count + usize::from(index < total % count);
        Ok((0..count)
            .map(|index| QueueBudget {
                tcp_flows: match tcp {
                    Some(total) => share(total, index),
                    None if count == 1 => own_tcp,
                    None => (own_tcp / count).max(MIN_FLOW_CAPACITY.min(own_tcp)),
                },
                udp_flows: share(udp, index).max(1),
                pool_chunks: match limits.pool_chunks {
                    Some(total) => share(total, index),
                    None if count == 1 => POOL_LIMIT,
                    None => (POOL_LIMIT / count).max(POOL_LIMIT_MIN),
                },
            })
            .collect())
    }
}

fn admitting(what: &str, total: Option<NonZeroUsize>, count: usize) -> io::Result<Option<usize>> {
    match total.map(NonZeroUsize::get) {
        Some(total) if total < count => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the {what} flow limit of {total} is below the device's {count} queues"),
        )),
        total => Ok(total),
    }
}
