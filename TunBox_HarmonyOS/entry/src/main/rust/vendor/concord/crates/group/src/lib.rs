#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod bridge;
mod cache;
mod check;
mod deps;
mod error;
mod first_write;
mod group;
pub mod health;
mod members;
mod node;
mod outbounds;
mod priority;
mod provider;
mod public_suffix;
mod selection;
mod shared;
mod smart;
mod state_dirs;
mod strategy;
mod urltest;
mod views;

#[cfg(test)]
mod tests;

pub use bridge::ProxyFactory;
pub use cache::{
    CacheGate, CacheGuard, Payload, Response, Revalidation, commit_cache, confine_source, is_stale,
    warn_unusable_cache, with_cache_gate,
};
pub use check::Check;
pub use concord_common::{DEFAULT_TEST_URL, TestUrl};
pub use deps::{
    BuildFailure, Built, Builtin, DEFAULT_TEST_TIMEOUT, EnvFactory, GroupDeps, NoDefaults,
    NodeFactory, RouteMoved, TestDefaults,
};
pub use error::{GroupError, ProviderError};
pub use group::{Emptiness, Group, Members, Pick, Policy, Touch};
pub use health::{DelayRecord, HealthSnapshot, NodeHealth, Outcome, StatusRanges, UrlHealth};
pub use node::{Ghost, Item, Leaf, Node};
pub use outbounds::{
    Outbounds, Prepared, Resolved, SelectError, Staged, load_balancer_exit, node_exit,
};
pub use provider::{
    Claim, ProviderNodes, ProviderView, ProxyProvider, SubscriptionInfo, VehicleType,
};
pub use public_suffix::registrable_domain;
pub use selection::SelectionStore;
pub use smart::{FlowEnd, SmartFlow};
pub use strategy::Strategy;
pub use urltest::{DelayTarget, DelayTest};
pub use views::{GroupView, NodeStateView, NodeView, ProxyView, ProxyViews};
