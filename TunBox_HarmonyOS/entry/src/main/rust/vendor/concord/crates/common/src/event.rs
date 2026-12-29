use std::sync::Arc;
use std::time::SystemTime;

use crate::conn::ConnRecord;
use crate::options::{FindProcessMode, LogLevel, TunnelMode};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Initiator {
    App,
    Rule,
    Direct,
    Proxy,
    #[default]
    Other,
}

impl Initiator {
    pub fn as_str(self) -> &'static str {
        match self {
            Initiator::App => "app",
            Initiator::Rule => "rule",
            Initiator::Direct => "direct",
            Initiator::Proxy => "proxy",
            Initiator::Other => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LogRecord {
    pub level: LogLevel,
    pub payload: String,
}

/// `value` is milliseconds when positive, -1 for a timeout, -2 for a failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelayResult {
    pub url: String,
    pub name: String,
    pub value: i32,
}

#[derive(Clone, Debug)]
pub struct DnsRecord {
    pub id: u64,
    pub domain: String,
    pub qtype: String,
    pub initiator: Initiator,
    pub upstream: String,
    pub cached: bool,
    pub answers: Vec<String>,
    pub rcode: String,
    pub error: String,
    pub delay_ms: i64,
    pub time: SystemTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    ProxyProvider,
    RuleProvider,
    Geo,
    /// The remote files of the MITM module of that name.
    MitmModule,
}

/// What a finished fetch did to the content in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresh {
    Updated,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourcePhase {
    Updating,
    Updated,
    Unchanged,
    Failed(String),
}

impl ResourcePhase {
    pub fn of<E: std::fmt::Display>(outcome: &Result<Refresh, E>) -> Self {
        match outcome {
            Ok(Refresh::Updated) => ResourcePhase::Updated,
            Ok(Refresh::Unchanged) => ResourcePhase::Unchanged,
            Err(err) => ResourcePhase::Failed(err.to_string()),
        }
    }
}

/// The error of a fetch cut short because its config was replaced or the core
/// stopped.
pub const SUPERSEDED: &str = "superseded";

/// One fetch as a host hears of it: `updating` when it starts, then its
/// outcome, or `failed` with `SUPERSEDED` when it is dropped unfinished, so
/// every fetch a host saw start also ends.
pub struct Fetch<R: Fn(ResourcePhase)> {
    report: R,
    open: bool,
}

impl<R: Fn(ResourcePhase)> Fetch<R> {
    pub fn start(report: R) -> Self {
        report(ResourcePhase::Updating);
        Fetch { report, open: true }
    }

    pub fn finish(mut self, phase: ResourcePhase) {
        self.open = false;
        (self.report)(phase);
    }
}

impl<R: Fn(ResourcePhase)> Drop for Fetch<R> {
    fn drop(&mut self) {
        if self.open {
            (self.report)(ResourcePhase::Failed(SUPERSEDED.to_string()));
        }
    }
}

/// One step of a provider or geo database fetch, whatever started it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceUpdate {
    pub kind: ResourceKind,
    pub name: Arc<str>,
    pub phase: ResourcePhase,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteStamp {
    pub epoch: u64,
    pub version: u64,
}

/// What a route watcher is told. `running` is read only as the epoch moves, so a
/// host never pairs the listeners' state with an epoch from before they changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteView {
    pub stamp: RouteStamp,
    pub running: bool,
}

/// Who asked for a change of state a host keeps: the host over its own
/// connection, a dashboard through the external controller, or the core
/// itself, as when a fallback group drops a pick whose node died.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Host,
    Controller,
    Core,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunView {
    pub enable: bool,
    pub device: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub dns_hijack: Vec<String>,
    pub mtu: u32,
}

/// The general settings in force; `seq` is the last change they reflect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralView {
    pub seq: u64,
    pub port: u16,
    pub socks_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: String,
    pub lan_allowed_ips: Vec<String>,
    pub lan_disallowed_ips: Vec<String>,
    pub users: Vec<String>,
    pub skip_auth_prefixes: Vec<String>,
    pub mode: TunnelMode,
    pub log_level: LogLevel,
    pub ipv6: bool,
    pub tcp_concurrent: bool,
    pub unified_delay: bool,
    pub find_process_mode: FindProcessMode,
    pub interface_name: String,
    pub routing_mark: u32,
    pub sniffing: bool,
    pub global_ua: String,
    pub keep_alive_idle: u32,
    pub keep_alive_interval: u32,
    pub disable_keep_alive: bool,
    pub geo_auto_update: bool,
    pub geo_update_interval: u32,
    pub geox_url: Vec<(&'static str, String)>,
    pub tun: TunView,
    pub selections: Vec<(String, String)>,
    pub fell_back: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// An empty `proxy` clears the pick.
    Selected { group: String, proxy: String },
    /// The settings in force once the change took effect.
    General(Box<GeneralView>),
    /// A config apply replaced the picks with the ones it was given.
    Applied,
}

/// `seq` orders every change across origins in the order it took effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateChange {
    pub seq: u64,
    pub origin: Origin,
    pub change: Change,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficDelta {
    pub seq: u64,
    pub upload: u64,
    pub download: u64,
}

/// What a MITM script posted with `$notification.post`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptNotification {
    pub script: String,
    pub title: String,
    pub subtitle: String,
    pub body: String,
    /// What opening it opens; empty when the script gave nothing.
    pub url: String,
    pub at: SystemTime,
    /// The `connection.watch` id of the upstream connection the script's exchange went out on.
    pub connection: Option<u64>,
    pub exchange: Option<i64>,
}

#[derive(Clone, Debug)]
pub enum CoreEvent {
    Log(LogRecord),
    Delay(DelayResult),
    Request(Arc<ConnRecord>),
    RequestTraffic(Vec<TrafficDelta>),
    Dns(DnsRecord),
    Resource(ResourceUpdate),
    RouteChanged(RouteView),
    DialerLoop(Arc<str>),
    State(StateChange),
    ScriptNotification(ScriptNotification),
}

/// Check `enabled` before building an event: Android runs without a listener for
/// as long as the Flutter engine is gone.
pub trait EventSink: Send + Sync {
    fn enabled(&self) -> bool;
    fn publish(&self, event: CoreEvent);

    /// Synchronous sinks publish in stamp order. Queued sinks return the wakeup
    /// to run after the route lock is released.
    fn enqueue_route(&self, view: RouteView) -> Option<Box<dyn FnOnce() + Send>> {
        self.publish(CoreEvent::RouteChanged(view));
        None
    }

    /// The first half of [`publish`](Self::publish), for a caller that fixes the event's place
    /// under a lock: queues it without waking or calling a receiver, and returns the rest,
    /// which the caller runs once the lock is released. A sink with no queue of its own
    /// delivers from the returned call.
    fn enqueue<'a>(&'a self, event: CoreEvent) -> Box<dyn FnOnce() + Send + 'a> {
        Box::new(move || self.publish(event))
    }

    /// Whether any subscriber wants periodic per-connection traffic counters.
    /// Sinks that do not separate topics inherit [`enabled`](Self::enabled).
    fn wants_connection_counters(&self) -> bool {
        self.enabled()
    }

    /// Whether any subscriber wants DNS records, which copy a whole answer to build.
    /// Sinks that do not separate topics inherit [`enabled`](Self::enabled).
    fn wants_dns(&self) -> bool {
        self.enabled()
    }

    /// Whether the event was queued. A report of cumulative totals retries when it
    /// was not, and so must not count itself as delivered.
    fn offer(&self, event: CoreEvent) -> bool {
        self.publish(event);
        true
    }

    /// A listed connection ended; its counters no longer move.
    fn closed(&self, _record: &ConnRecord) {}

    /// A connection that failed to open: listed as opened and closed at once.
    fn failed(&self, record: Arc<ConnRecord>) {
        self.publish(CoreEvent::Request(record.clone()));
        self.closed(&record);
    }
}

pub struct NullSink;

impl EventSink for NullSink {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: CoreEvent) {}
}
