//! The networks a device joins. A network is not a proxy: its names and addresses are its own
//! before any mode or rule is asked, and it runs for as long as the core does.

mod attempt;
mod claims;
mod control;
pub mod digest;
mod inbox;
#[cfg(test)]
#[path = "tests/alloc.rs"]
mod inline_alloc;
mod inline_gate;
mod launch;
mod outbound;
mod receipts;
mod remembered;
mod service;
mod service_start;
mod slot;
mod slot_view;
mod tailnet;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(any(test, feature = "test-support"))]
mod testing;
mod tunnel;
mod via;

pub use claims::{Claims, LeftOut};
pub use concord_tsnet::runtime_bytes as tailscale_runtime_bytes;
pub use remembered::{SUFFIXES_FILE, StateFile};
pub use service::{
    Committed, Mesh, MeshPlan, ReconcileGoal, ReconcileOutcome, Staged, StagedToken, Stale,
    TailscaleSpec,
};
pub use slot::{Inbound, StagedGuard, TailnetSlot};
pub use tailnet::Snapshot;
