use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::mesh::{MeshLogin, ask_completed};
use concord_common::sync::lock;
use concord_common::{Initiator, IpVersion, LookupIps, RawSocket, Tasks};
use concord_platform::Platform;
use concord_proxy::stack::dns;
use concord_proxy::stack::{
    DirectRx, GSO_MAX_SEGMENTS, INLINE_RX_SUPPORTED, Outbound, RxReturn, Stack, StackConfig,
    StackDriver, StackRecv, TAILSCALE_MTU,
};
use concord_tsnet::{BATCH, Conns, Event, Host};
use hickory_proto::rr::RecordType;
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::attempt::GateReject;
use super::inline_gate::{DetachStart, InlineGate, StopHandle};
use super::launch::{Attempt, AttemptExit, AttemptExitSlot, NodeOps, NodeSlot};
use super::service::wait_on;
use super::slot::{ApplyResult, ExitReason, GenerationEnv, SlotEvent, TailnetSlot, TunnelUpdate};
use super::via::Via;

const _: () = assert!(GSO_MAX_SEGMENTS <= BATCH);

/// mihomo's DNS request timeout, for a query to the node's resolver and for the node's own
/// lookup of a control or DERP host.
pub(super) const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const LOOKUP_TIMEOUT: Duration = DNS_TIMEOUT;

/// Input-only stack target forwarded from Go callbacks to `supervise` (no `Failed` variant:
/// all lifecycle exits settle exclusively through `AttemptExit` / `SlotEvent::Fail`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum DesiredStack {
    #[default]
    Idle,
    NeedsLogin(MeshLogin),
    Run(Vec<IpAddr>),
}

pub(super) type VersionedTarget = (u64, DesiredStack);

type DnsAnswer = oneshot::Sender<io::Result<Vec<u8>>>;
type ControlAnswer = oneshot::Sender<io::Result<String>>;
#[cfg(test)]
type SendSpawnHook = Box<dyn FnOnce(tokio::task::AbortHandle) + Send>;

/// What the Go side calls back into, on its own threads.
pub(super) struct Bridge {
    gen_env: GenerationEnv,
    tasks: Tasks,
    slot: TailnetSlot,
    attempt: Attempt,
    exit: AttemptExitSlot,
    platform: Arc<dyn Platform>,
    desired_lock: Mutex<()>,
    desired: watch::Sender<VersionedTarget>,
    readable: Arc<Notify>,
    inline: InlineGate,
    #[cfg(test)]
    before_inline: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    on_detach_timed_out: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    writable: Notify,
    answers: Mutex<HashMap<u64, DnsAnswer>>,
    next_query: AtomicU64,
    controls: Mutex<HashMap<u64, ControlAnswer>>,
    next_control: AtomicU64,
    via: Arc<Via>,
    name: Arc<str>,
    /// The node's last complaint, which a dial that gives up waiting reports: a refused auth key
    /// comes only as one.
    complaint: Mutex<Option<String>>,
    #[cfg(test)]
    pub(super) on_writable_pending: Mutex<Option<Arc<Notify>>>,
    #[cfg(test)]
    pub(super) on_send_spawned: Mutex<Option<SendSpawnHook>>,
    #[cfg(test)]
    pub(super) on_send_done: Mutex<Option<Arc<Notify>>>,
    #[cfg(test)]
    pub(super) supervise_pause: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

impl Bridge {
    pub(super) fn new(
        start: Start,
        tasks: &Tasks,
    ) -> (Arc<Bridge>, watch::Receiver<VersionedTarget>) {
        let (desired, watching) = watch::channel((0, DesiredStack::Idle));
        let bridge = Bridge {
            via: start.attempt.conns.clone(),
            gen_env: start.gen_env,
            tasks: tasks.clone(),
            slot: start.slot,
            attempt: start.attempt,
            exit: start.exit,
            platform: start.platform,
            desired_lock: Mutex::new(()),
            desired,
            readable: Arc::new(Notify::new()),
            inline: InlineGate::new(),
            #[cfg(test)]
            before_inline: std::sync::OnceLock::new(),
            #[cfg(test)]
            on_detach_timed_out: std::sync::OnceLock::new(),
            writable: Notify::new(),
            answers: Mutex::new(HashMap::new()),
            next_query: AtomicU64::new(1),
            controls: Mutex::new(HashMap::new()),
            next_control: AtomicU64::new(1),
            name: start.name,
            complaint: Mutex::new(None),
            #[cfg(test)]
            on_writable_pending: Mutex::new(None),
            #[cfg(test)]
            on_send_spawned: Mutex::new(None),
            #[cfg(test)]
            on_send_done: Mutex::new(None),
            #[cfg(test)]
            supervise_pause: Mutex::new(None),
        };
        (Arc::new(bridge), watching)
    }

    fn publish_target(&self, next: DesiredStack, update: TunnelUpdate) {
        self.publish_target_from(|_| true, next, update);
    }

    /// Takes the node's stack out of service until the node sends its addresses again.
    pub(super) fn leave_run(&self) {
        let running = |target: &DesiredStack| matches!(target, DesiredStack::Run(_));
        self.publish_target_from(running, DesiredStack::Idle, TunnelUpdate::Cleared);
    }

    fn publish_target_from(
        &self,
        from: impl FnOnce(&DesiredStack) -> bool,
        next: DesiredStack,
        update: TunnelUpdate,
    ) {
        let _guard = lock(&self.desired_lock);
        let (cur_ver, cur_target) = self.desired.borrow().clone();
        if cur_target == next || !from(&cur_target) {
            return;
        }
        let next_ver = cur_ver.wrapping_add(1);
        // Commit target version to `TailnetSlot` FIRST, then publish to `supervise` so
        // `supervise` can never submit `Ready(next_ver)` before `slot` advances to `next_ver`.
        let _ = self.slot.apply(SlotEvent::Tunnel {
            generation: self.attempt.generation,
            target_ver: next_ver,
            update,
        });
        self.desired.send_replace((next_ver, next));
    }

    fn login(&self, report: &str) {
        let login = match crate::control::login_report(report) {
            Ok(login) => login,
            Err(err) => {
                tracing::warn!("[Tailscale]({}) bad login report: {err}", self.name);
                return;
            }
        };
        match &login {
            MeshLogin::Idle => {
                self.publish_target(DesiredStack::Idle, TunnelUpdate::Cleared);
                return;
            }
            MeshLogin::Fetching => {}
            MeshLogin::Ready(url) => {
                tracing::warn!("[Tailscale]({}) to authenticate, visit: {url}", self.name);
            }
            MeshLogin::Failed(why) => {
                tracing::warn!("[Tailscale]({}) login failed: {why}", self.name);
            }
        }
        self.publish_target(
            DesiredStack::NeedsLogin(login.clone()),
            TunnelUpdate::NeedsLogin(login),
        );
    }

    pub(super) fn slot(&self) -> (&TailnetSlot, u64) {
        (&self.slot, self.attempt.generation)
    }

    pub(super) fn attempt(&self) -> &Attempt {
        &self.attempt
    }

    pub(super) fn take_exit(&self) -> Option<AttemptExit> {
        lock(&self.exit).take()
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn readable_wake(&self) -> Arc<Notify> {
        self.readable.clone()
    }

    pub(super) fn attach_inline(&self, stack: Arc<Stack>) -> bool {
        self.inline.attach(stack)
    }

    /// Fires `stop` now if no inline borrow holds `target`, else returns the task that fires it
    /// once they have all exited.
    fn finish_or_spawn_detach(
        self: &Arc<Self>,
        target: &Arc<Stack>,
        stop: StopHandle,
    ) -> Option<tokio::task::JoinHandle<()>> {
        match self.inline.begin_detach(target) {
            DetachStart::Detached => {
                stop.fire();
                None
            }
            DetachStart::Draining => {
                let bridge = self.clone();
                Some(self.tasks.spawn_to_end_join(async move {
                    bridge.inline.wait_drained().await;
                    bridge.inline.finish_detach();
                    stop.fire();
                }))
            }
        }
    }

    #[cfg(test)]
    pub(super) fn inline_in_flight(&self) -> usize {
        self.inline.in_flight()
    }

    #[cfg(test)]
    pub(super) fn is_inline_drained(&self) -> bool {
        self.inline.is_drained()
    }

    #[cfg(test)]
    pub(super) fn is_inline_idle(&self) -> bool {
        self.inline.is_idle()
    }

    pub(super) fn last_complaint(&self) -> Option<String> {
        lock(&self.complaint).clone()
    }

    #[cfg(test)]
    pub(super) fn set_before_inline(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.before_inline.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn set_on_detach_contended(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.inline.set_on_detach_contended(hook);
    }

    #[cfg(test)]
    pub(super) fn set_on_detach_timed_out(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_detach_timed_out.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn notify_detach_timed_out(&self) {
        if let Some(hook) = self.on_detach_timed_out.get() {
            hook();
        }
    }

    pub(super) fn next_control(&self) -> (u64, oneshot::Receiver<io::Result<String>>) {
        let id = self.next_control.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.controls).insert(id, tx);
        (id, rx)
    }

    pub(super) fn cancel_control(&self, id: u64) {
        lock(&self.controls).remove(&id);
    }

    #[cfg(test)]
    pub(super) fn pending_control_count(&self) -> usize {
        lock(&self.controls).len()
    }
}

impl Host for Bridge {
    fn readable(&self) {
        struct NotifyOnDrop<'a>(&'a Notify);
        impl Drop for NotifyOnDrop<'_> {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }
        // Guarantees driver wakeup even if inline RX panics before FFI catches the unwind.
        let _wake = NotifyOnDrop(&self.readable);
        if INLINE_RX_SUPPORTED && let Some(borrow) = self.inline.try_borrow() {
            #[cfg(test)]
            if let Some(hook) = self.before_inline.get() {
                hook();
            }
            borrow.stack().try_inline_rx();
        }
    }

    fn writable(&self) {
        self.writable.notify_one();
    }

    fn prepare_socket(
        &self,
        socket: RawSocket,
        ipv6: bool,
        _datagram: bool,
        dest: Option<&str>,
    ) -> bool {
        let dest = dest
            .and_then(|text| text.parse::<std::net::SocketAddr>().ok())
            .map(|addr| addr.ip())
            .filter(|ip| !ip.is_unspecified());
        let env = self.gen_env.env.load();
        let opts = self.gen_env.opts.load();
        match env.sockets.prepare_foreign(socket, ipv6, dest, &opts) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(
                    "[Tailscale]({}) preparing a socket failed: {err}",
                    self.name
                );
                false
            }
        }
    }

    fn event(&self, event: Event<'_>) {
        match event {
            Event::Login(report) => self.login(report),
            Event::State(state) => {
                tracing::info!("[Tailscale]({}) state: {state}", self.name);
                // ipn's name for a node that was told not to run.
                if state == "Stopped" {
                    self.leave_run();
                }
            }
            Event::Addrs(json) => {
                let addrs = parse_addrs(json);
                *lock(&self.complaint) = None;
                self.publish_target(DesiredStack::Run(addrs), TunnelUpdate::Cleared);
            }
            Event::Log(line) => tracing::info!("[Tailscale]({}) {line}", self.name),
            Event::Debug(line) => tracing::debug!("[Tailscale]({}) {line}", self.name),
            Event::Error(why) => {
                tracing::warn!("[Tailscale]({}) {why}", self.name);
                *lock(&self.complaint) = Some(why.to_string());
            }
            Event::Netmap(json) => {
                let links = self.platform.local_prefixes();
                if let ApplyResult::BadDigest(err) = self.slot.apply(SlotEvent::Netmap {
                    generation: self.attempt.generation,
                    json,
                    links: &links,
                }) {
                    tracing::warn!("[Tailscale]({}) bad netmap digest: {err}", self.name);
                }
            }
            Event::Failed(why) => {
                tracing::warn!("[Tailscale]({}) stopped: {why}", self.name);
                let _ = self.slot.apply(SlotEvent::Fail {
                    attempt_id: self.attempt.id,
                    generation: self.attempt.generation,
                    reason: ExitReason::GoFailed(why.to_string()),
                });
            }
        }
    }

    fn dns_answer(&self, id: u64, answer: Result<&[u8], &str>) {
        if let Some(waiter) = lock(&self.answers).remove(&id) {
            let _ = waiter.send(answer.map(<[u8]>::to_vec).map_err(io::Error::other));
        }
    }

    fn control_reply(&self, id: u64, reply: io::Result<&str>) {
        if let Some(waiter) = lock(&self.controls).remove(&id) {
            let _ = waiter.send(reply.map(str::to_string));
        }
    }

    fn lookup(&self, host: &str, version: IpVersion) -> Option<Vec<IpAddr>> {
        let (env, name) = (self.gen_env.env.load_full(), host.to_string());
        let lookup = async move {
            let lookup = env.resolver.lookup(&name, version, Initiator::Proxy);
            tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await
        };
        match wait_on(&self.tasks, lookup) {
            Some(Ok(Ok(found))) => Some(found.v4.into_iter().chain(found.v6).collect()),
            Some(Ok(Err(err))) => {
                tracing::warn!("[Tailscale]({}) resolving {host} failed: {err}", self.name);
                None
            }
            _ => None,
        }
    }

    fn verbose(&self) -> bool {
        tracing::enabled!(tracing::Level::DEBUG)
    }

    fn conns(&self) -> &dyn Conns {
        &*self.via
    }
}

fn parse_addrs(json: &str) -> Vec<IpAddr> {
    let value: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    ["ipv4", "ipv6"]
        .iter()
        .filter_map(|key| value.get(key)?.as_str()?.parse().ok())
        .collect()
}

static NEXT_STACK_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) enum ExchangeErr {
    StaleRev,
    Io(io::Error),
}

/// A userspace IP stack bound to one set of Tailscale addresses; the node itself belongs to
/// `Launch` and `NodeSlot`.
pub(crate) struct Tunnel {
    pub(crate) stack: Arc<Stack>,
    node: Arc<NodeSlot>,
    bridge: Arc<Bridge>,
    stack_id: u64,
    addrs: Vec<IpAddr>,
    launch_stop: CancellationToken,
    tearing_down: AtomicBool,
    driver: StackDriver,
    /// Sole consumable stop owner (`send_stop` + `driver`), taken at most once by `request_stop`.
    stop_owner: Mutex<Option<StopHandle>>,
    #[cfg(test)]
    send_stop_obs: CancellationToken,
}

pub(super) struct Start {
    pub(super) name: Arc<str>,
    pub(super) config: String,
    pub(super) gen_env: GenerationEnv,
    pub(super) slot: TailnetSlot,
    pub(super) attempt: Attempt,
    pub(super) exit: AttemptExitSlot,
    pub(super) platform: Arc<dyn Platform>,
}

impl Tunnel {
    pub(super) fn wire(
        bridge: Arc<Bridge>,
        node: Arc<NodeSlot>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
        launch: &CancellationToken,
    ) -> (
        Arc<Self>,
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
        RxReturn,
    ) {
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: addrs.clone(),
                mtu: TAILSCALE_MTU,
                gso: true,
            },
            tasks,
            Some(rx),
        );
        if INLINE_RX_SUPPORTED {
            bridge.attach_inline(wired.stack.clone());
        }
        let stack_id = NEXT_STACK_ID.fetch_add(1, Ordering::Relaxed);
        let send_stop = CancellationToken::new();
        let stop_handle = StopHandle::new(send_stop.clone(), wired.driver.clone());
        let tunnel = Arc::new(Tunnel {
            stack: wired.stack,
            node,
            bridge,
            stack_id,
            addrs,
            launch_stop: launch.clone(),
            tearing_down: AtomicBool::new(false),
            driver: wired.driver,
            stop_owner: Mutex::new(Some(stop_handle)),
            #[cfg(test)]
            send_stop_obs: send_stop.clone(),
        });
        tunnel.bridge.via.carry_on(&tunnel, &tunnel.node);
        let (send, send_done) = tunnel.spawn_send(tasks, send_stop, wired.recv);
        (tunnel, send, send_done, wired.rx_return)
    }

    fn spawn_send(
        &self,
        tasks: &Tasks,
        send_stop: CancellationToken,
        mut outgoing: StackRecv,
    ) -> (
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
    ) {
        let node = self.node.clone();
        let bridge = self.bridge.clone();
        let driver = self.driver.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let handle = tasks.with_stop(send_stop).spawn(async move {
            let outcome = send(&mut outgoing, &node, &bridge, &driver).await;
            if let Err(err) = &outcome {
                tracing::warn!("[Tailscale]({}) send ended: {err}", bridge.name);
            }
            let _ = done_tx.send(outcome);
            #[cfg(test)]
            if let Some(hook) = lock(&bridge.on_send_done).as_ref() {
                hook.notify_one();
            }
            driver.wait_exited().await;
            drop(outgoing);
        });
        #[cfg(test)]
        if let Some(hook) = lock(&self.bridge.on_send_spawned).take() {
            hook(handle.abort_handle());
        }
        (handle, done_rx)
    }

    pub(super) fn addrs(&self) -> &[IpAddr] {
        &self.addrs
    }

    pub(super) fn bridge(&self) -> &Bridge {
        &self.bridge
    }

    pub(super) fn usable(&self) -> bool {
        !self.launch_stop.is_cancelled()
            && !self.tearing_down.load(Ordering::Acquire)
            && !self.driver.is_finished()
    }

    pub(super) async fn wait_driver_exited(&self) {
        self.driver.wait_exited().await;
    }

    #[cfg(test)]
    pub(super) fn driver_finished(&self) -> bool {
        self.driver.is_finished()
    }

    #[cfg(test)]
    pub(super) fn send_stop_is_cancelled(&self) -> bool {
        self.send_stop_obs.is_cancelled()
    }

    /// The only stop entry, and non-blocking: forbids new `Bridge` inline borrows and stops
    /// `send_stop` and `driver` now if none is in flight, else returns the cold task that stops
    /// them after the last one exits. Only the first call does anything.
    pub(super) fn request_stop(&self) -> StopRequest {
        self.tearing_down.store(true, Ordering::Release);
        let Some(stop) = lock(&self.stop_owner).take() else {
            return StopRequest::Repeated;
        };
        match self.bridge.finish_or_spawn_detach(&self.stack, stop) {
            None => StopRequest::Fired,
            Some(cold) => StopRequest::Draining(cold),
        }
    }

    /// Awaits `Stopped::drop` confirmation (DirectRx close/return and TCP shutdown) up to
    /// `deadline` after the stop has fired.
    pub(super) async fn wait_driver_stopped_until(&self, deadline: tokio::time::Instant) -> bool {
        self.driver.wait_finished_until(deadline).await
    }

    #[cfg(test)]
    pub(super) fn stop_driver(&self) {
        self.driver.stop();
    }

    pub(super) fn stack_id(&self) -> u64 {
        self.stack_id
    }

    pub(super) fn while_open<R>(&self, f: impl FnOnce() -> R) -> Result<R, GateReject> {
        self.node.while_open(f)
    }

    pub(super) async fn exchange_admitted(
        &self,
        rev: u64,
        query: &[u8],
    ) -> Result<Vec<u8>, ExchangeErr> {
        let id = self.bridge.next_query.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.bridge.answers).insert(id, tx);
        match self
            .node
            .with_admitted_rev(rev, |node| node.query_dns(id, query))
        {
            Ok(true) => {}
            Ok(false) | Err(GateReject::Revoked) => {
                lock(&self.bridge.answers).remove(&id);
                return Err(ExchangeErr::Io(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            Err(GateReject::StaleRev) => {
                lock(&self.bridge.answers).remove(&id);
                return Err(ExchangeErr::StaleRev);
            }
        }
        let answer = tokio::time::timeout(DNS_TIMEOUT, rx).await;
        lock(&self.bridge.answers).remove(&id);
        match answer {
            Ok(Ok(Ok(answer))) => Ok(answer),
            Ok(Ok(Err(err))) => Err(ExchangeErr::Io(err)),
            Ok(Err(_)) => Err(ExchangeErr::Io(io::Error::from(io::ErrorKind::BrokenPipe))),
            Err(_) => Err(ExchangeErr::Io(io::Error::from(io::ErrorKind::TimedOut))),
        }
    }

    /// A and AAAA through the node's resolver after the slot selects the attempt for the permit.
    pub(super) async fn lookup_admitted(
        &self,
        rev: u64,
        host: &str,
        completions: &[String],
    ) -> Result<LookupIps, ExchangeErr> {
        let ask = |rtype| async move {
            let one = |name: String| async move {
                let (id, wire) = dns::query(&name, rtype).map_err(ExchangeErr::Io)?;
                let answer = self.exchange_admitted(rev, &wire).await?;
                dns::parse(&answer, id)
                    .ok_or_else(|| ExchangeErr::Io(io::ErrorKind::InvalidData.into()))
            };
            let found = |answer: &dns::Answer| !answer.nxdomain;
            ask_completed(host, completions.to_vec(), found, one)
                .await
                .map(|answer| answer.ips)
        };
        let (v4, v6) = tokio::join!(ask(RecordType::A), ask(RecordType::AAAA));
        if matches!(v4, Err(ExchangeErr::StaleRev)) || matches!(v6, Err(ExchangeErr::StaleRev)) {
            return Err(ExchangeErr::StaleRev);
        }
        let found = LookupIps {
            v4: v4.unwrap_or_default(),
            v6: v6.unwrap_or_default(),
        };
        if found.is_empty() {
            return Err(ExchangeErr::Io(
                concord_common::CoreError::IpNotFound(host.to_string()).into(),
            ));
        }
        Ok(found)
    }
}

pub(super) enum StopRequest {
    Fired,
    Draining(tokio::task::JoinHandle<()>),
    Repeated,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        drop(self.request_stop());
    }
}

async fn send(
    outgoing: &mut StackRecv,
    node: &NodeSlot,
    bridge: &Bridge,
    driver: &StackDriver,
) -> io::Result<()> {
    let mut packets: Vec<Outbound> = Vec::with_capacity(BATCH);
    loop {
        outgoing.recycle_gso(&mut packets);
        outgoing.recv_many_gso(&mut packets, BATCH).await?;
        let mut done = 0;
        while done < packets.len() {
            let rest = packets.get(done..).unwrap_or_default();
            let notified = bridge.writable.notified();
            let sent = node.with(|node| {
                node.send_gso(
                    rest.iter()
                        .map(|item| (item.packet.as_ref(), item.gso_size)),
                )
            })?;
            done += sent;
            if sent == 0 {
                #[cfg(test)]
                let wait_writable = async {
                    let mut notified = std::pin::pin!(notified);
                    std::future::poll_fn(|cx| {
                        if notified.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        if let Some(hook) = lock(&bridge.on_writable_pending).take() {
                            hook.notify_one();
                        }
                        std::task::Poll::Pending
                    })
                    .await
                };
                #[cfg(not(test))]
                let wait_writable = notified;
                tokio::select! {
                    biased;
                    () = driver.wait_exited() => {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                    () = wait_writable => {}
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use super::*;
    use crate::slot::{ApplyResult, DirReceipts, StartRequest};
    use crate::tailnet::Tailnet;
    use crate::testing::{login_ready, test_env};
    use concord_tsnet::{Io, Through};

    use crate::via::settled;

    #[tokio::test]
    async fn a_login_url_is_published_and_held_for_the_next_dial() {
        let env = test_env();
        let tracked = crate::testing::Tracked::new();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::new(),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(env, concord_common::SockOpts::default());
        let (mut attempt, node_tasks) = Attempt::new_for_unit(1, &tracked.tasks);
        let ApplyResult::Started { generation, .. } = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: crate::slot::StartLease::Current,
        })) else {
            panic!("expected Started");
        };
        attempt.generation = generation;
        let exit = AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone());
        let start = Start {
            name: "ts".into(),
            config: String::new(),
            gen_env,
            slot: slot.clone(),
            attempt,
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: crate::testing::test_platform(),
        };
        let (bridge, desired) = Bridge::new(start, &node_tasks);
        let watch = slot.watch();
        bridge.event(Event::Login(&login_ready("https://login.test/a")));
        assert_eq!(
            *desired.borrow(),
            (
                1,
                DesiredStack::NeedsLogin(MeshLogin::Ready("https://login.test/a".into()))
            )
        );
        assert!(watch.has_changed().unwrap());
        assert!(slot.view().needs_login);
        let err = match slot.tunnel_for_gen(1, Duration::from_millis(50)).await {
            Err(crate::slot::TunnelGenErr::Io(err)) => err,
            _ => panic!("NeedsLogin must fail tunnel wait with PermissionDenied"),
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/a"));
    }

    #[tokio::test]
    async fn a_dial_waits_while_a_login_link_is_fetched_and_fails_with_the_reason_there_is_none() {
        let tracked = crate::testing::Tracked::new();
        let (start, slot, ..) = test_start_fixture("ts", PathBuf::new(), &tracked.tasks);
        let (bridge, desired) = Bridge::new(start, &tracked.tasks);
        let wait = || slot.tunnel_for_gen(1, Duration::from_millis(50));
        let refused = |outcome: Result<_, crate::slot::TunnelGenErr>| match outcome {
            Err(crate::slot::TunnelGenErr::Io(err)) => err,
            _ => panic!("no tunnel is up"),
        };

        bridge.event(Event::Login(r#"{"state":"fetching"}"#));
        assert!(slot.view().needs_login);
        assert_eq!(refused(wait().await).kind(), io::ErrorKind::TimedOut);

        bridge.event(Event::Login(r#"{"state":"failed","error":"invalid key"}"#));
        let err = refused(wait().await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), "tailscale node needs login: invalid key");

        bridge.event(Event::Login(r#"{"state":"idle"}"#));
        assert!(!slot.view().needs_login);
        assert_eq!(*desired.borrow(), (3, DesiredStack::Idle));
    }

    pub(crate) fn desired_receiver(bridge: &Bridge) -> watch::Receiver<VersionedTarget> {
        bridge.desired.subscribe()
    }

    pub(crate) fn test_start_fixture(
        name: &str,
        dir: PathBuf,
        tasks: &Tasks,
    ) -> (Start, TailnetSlot, Attempt, Tasks) {
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            dir,
            DirReceipts::default(),
            tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), concord_common::SockOpts::default());
        let (mut attempt, node_tasks) = Attempt::new_for_unit(1, tasks);
        let ApplyResult::Started { generation, .. } = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: crate::slot::StartLease::Current,
        })) else {
            panic!("expected Started");
        };
        attempt.generation = generation;
        let exit = AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone());
        let start = Start {
            name: name.into(),
            config: String::new(),
            gen_env,
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: crate::testing::test_platform(),
        };
        (start, slot, attempt, node_tasks)
    }

    fn test_bridge(name: &str, tasks: &Tasks) -> (Arc<Bridge>, Arc<NodeSlot>) {
        let (start, _slot, _attempt, node_tasks) = test_start_fixture(name, PathBuf::new(), tasks);
        let (bridge, _desired) = Bridge::new(start, &node_tasks);
        let node = NodeSlot::new_for_test(crate::launch::ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: Arc::new(crate::launch::tests::MockState::default()),
                rx_taken: false,
            },
        ));
        (bridge, node)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_stack_waits_for_bridge_readable_borrow_and_never_drops_stack_on_callback_thread()
    {
        if !INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::mpsc as std_mpsc;

        struct TrackingRx {
            wake: Arc<Notify>,
            parked: Arc<Notify>,
            parked_once: bool,
            closed: Arc<AtomicBool>,
            inline_calls: Arc<AtomicUsize>,
        }

        impl DirectRx for TrackingRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                self.inline_calls.fetch_add(1, Ordering::SeqCst);
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
            fn prepare_park(&mut self) -> bool {
                if !self.parked_once {
                    self.parked_once = true;
                    self.parked.notify_one();
                }
                false
            }
        }

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-borrow", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        let paused_once = Arc::new(AtomicBool::new(false));
        bridge.set_before_inline(move || {
            if !paused_once.swap(true, Ordering::SeqCst) {
                let _ = entered_tx.try_send(());
                let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
            }
        });

        let parked = Arc::new(Notify::new());
        let parked_wait = parked.notified();
        let closed = Arc::new(AtomicBool::new(false));
        let inline_calls = Arc::new(AtomicUsize::new(0));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TrackingRx {
                wake: bridge.readable_wake(),
                parked: parked.clone(),
                parked_once: false,
                closed: closed.clone(),
                inline_calls: inline_calls.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        let tunnel = active.tunnel().clone();
        tokio::time::timeout(Duration::from_secs(2), parked_wait)
            .await
            .expect("driver did not complete the prepare_park handshake");
        // Attach explicitly so this Bridge borrow-lifetime test runs on every platform.
        bridge.attach_inline(tunnel.stack.clone());

        // Pause inside Bridge::readable AFTER borrowing &Stack and BEFORE entering Stack.inner.
        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || b_cb.readable());
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Bridge::readable did not borrow stack within timeout");
        assert_eq!(
            bridge.inline_in_flight(),
            1,
            "Bridge::readable must hold the inline borrow while paused"
        );
        assert_eq!(inline_calls.load(Ordering::SeqCst), 0);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });

        let t_stop = tunnel.clone();
        let closed_at_stop = closed.clone();
        let stop_task = tokio::spawn(async move {
            let rx = active.teardown(Duration::from_secs(2)).await;
            // Sample closed, finished, and returned rx immediately at teardown()'s return.
            (
                rx.is_some(),
                closed_at_stop.load(Ordering::SeqCst),
                t_stop.driver.is_finished(),
                rx.is_some(),
            )
        });
        contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stop_stack did not hit Bridge.inline lock contention within timeout");
        assert!(
            !tunnel.usable(),
            "stop_stack must cancel tunnel before detach"
        );
        assert_eq!(
            bridge.inline_in_flight(),
            1,
            "Bridge::readable borrow must still be active while stop_stack waits"
        );
        assert!(
            !stop_task.is_finished(),
            "stop_stack() returned while Bridge::readable still borrowed the old Stack"
        );
        assert!(!tunnel.send_stop_is_cancelled());
        assert!(!closed.load(Ordering::SeqCst));

        release_tx.send(()).unwrap();
        cb_thread.join().unwrap();
        let (stopped, closed_now, finished_now, returned_now) =
            tokio::time::timeout(Duration::from_secs(2), stop_task)
                .await
                .expect("stop_stack() did not return after Bridge::readable exited")
                .unwrap();
        assert!(stopped);
        assert!(closed_now);
        assert!(finished_now);
        assert!(returned_now);

        // Late callback after stop_stack() must never touch try_drain_single again.
        let after = inline_calls.load(Ordering::SeqCst);
        let b_late = bridge.clone();
        std::thread::spawn(move || b_late.readable())
            .join()
            .unwrap();
        assert_eq!(inline_calls.load(Ordering::SeqCst), after);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn stop_stack_waits_for_driver_drain_with_idle_bridge_and_times_out_cleanly() {
        use std::future::Future;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc as std_mpsc;
        use std::task::{Context, Poll, Waker};

        struct PausingDrainRx {
            wake: Arc<Notify>,
            // Set once `wire` has returned: a drain runs under the stack's lock, which
            // `wire` takes to add its listener.
            pause_next: Arc<AtomicBool>,
            entered: std_mpsc::SyncSender<()>,
            release: Arc<Mutex<std_mpsc::Receiver<()>>>,
            closed: Arc<AtomicBool>,
        }

        impl DirectRx for PausingDrainRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
                if !self.pause_next.swap(false, Ordering::SeqCst) {
                    return;
                }
                // A worker that only blocks can leave the runtime's timers unfired, the
                // teardown deadline among them; `block_in_place` hands its work over first.
                tokio::task::block_in_place(|| {
                    let _ = self.entered.try_send(());
                    let _ = lock(&self.release).recv_timeout(Duration::from_secs(5));
                });
            }
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
        }

        // Subcase A: Bridge is completely idle while driver holds inner inside drain_batches.
        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-drain", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node.clone(),
            Box::new(PausingDrainRx {
                wake: bridge.readable_wake(),
                pause_next: pause.clone(),
                entered: entered_tx,
                release: Arc::new(Mutex::new(release_rx)),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        let tunnel = active.tunnel().clone();
        pause.store(true, Ordering::SeqCst);
        bridge.readable_wake().notify_one();
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("driver did not enter drain_batches");

        // Poll production teardown future directly once to prove the stop already fired and the
        // driver wait is genuinely Pending while drain_batches is running.
        let mut stop_fut = std::pin::pin!(active.teardown(Duration::from_secs(2)));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(stop_fut.as_mut().poll(&mut cx), Poll::Pending),
            "teardown() must remain pending while driver is draining"
        );
        assert!(!tunnel.usable());
        assert!(bridge.is_inline_idle());
        assert!(!closed.load(Ordering::SeqCst));

        release_tx.send(()).unwrap();
        assert!(stop_fut.await.is_some());
        assert!(closed.load(Ordering::SeqCst));
        assert!(tunnel.driver.is_finished());

        // Subcase B: teardown times out cleanly when driver drain does not exit within grace.
        let (entered_tx2, entered_rx2) = std_mpsc::sync_channel(1);
        let (release_tx2, release_rx2) = std_mpsc::sync_channel(1);
        let closed2 = Arc::new(AtomicBool::new(false));
        let pause2 = Arc::new(AtomicBool::new(false));
        let launch_stop2 = CancellationToken::new();
        let active2 = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(PausingDrainRx {
                wake: bridge.readable_wake(),
                pause_next: pause2.clone(),
                entered: entered_tx2,
                release: Arc::new(Mutex::new(release_rx2)),
                closed: closed2.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 3])],
            &tracked.tasks,
            &launch_stop2,
        );
        let tunnel2 = active2.tunnel().clone();
        pause2.store(true, Ordering::SeqCst);
        bridge.readable_wake().notify_one();
        entered_rx2
            .recv_timeout(Duration::from_secs(2))
            .expect("second driver did not enter drain_batches");
        assert!(
            active2.teardown(Duration::from_millis(40)).await.is_none(),
            "teardown() must return None on driver timeout"
        );
        assert!(!closed2.load(Ordering::SeqCst));

        release_tx2.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), tunnel2.driver.wait_exited())
            .await
            .expect("second driver did not exit after release");
        assert!(closed2.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnel_drop_is_nonblocking_during_inline_borrow_and_defers_cleanup_f239() {
        if !INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-drop", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        let paused_once = Arc::new(AtomicBool::new(false));
        bridge.set_before_inline(move || {
            if !paused_once.swap(true, Ordering::SeqCst) {
                let _ = entered_tx.try_send(());
                let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
            }
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let (tunnel, send, _send_done, rx_return) = Tunnel::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: bridge.readable_wake(),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        assert!(!bridge.is_inline_idle());

        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || b_cb.readable());
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Bridge::readable did not borrow stack");
        assert_eq!(bridge.inline_in_flight(), 1);

        // Dropping the last Arc<Tunnel> MUST return immediately without blocking on the callback.
        let started = std::time::Instant::now();
        drop(tunnel);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "Tunnel::drop blocked waiting for Bridge::readable borrow"
        );
        assert!(!closed.load(Ordering::SeqCst));
        assert_eq!(bridge.inline_in_flight(), 1);

        release_tx.send(()).unwrap();
        cb_thread.join().unwrap();
        let rx = tokio::time::timeout(Duration::from_secs(2), rx_return)
            .await
            .expect("deferred stop did not complete driver teardown after borrow exit")
            .unwrap();
        assert!(rx.is_some());
        assert!(closed.load(Ordering::SeqCst));
        tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .expect("send task did not exit after deferred stop")
            .unwrap();
    }

    struct FramesRx {
        wake: Arc<Notify>,
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl DirectRx for FramesRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
            let batch = std::mem::take(&mut *lock(&self.frames));
            if !batch.is_empty() {
                visit(&batch.iter().map(Vec::as_slice).collect::<Vec<_>>());
            }
        }
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    fn checksum(parts: &[&[u8]]) -> [u8; 2] {
        let bytes = parts.concat();
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        (!(sum as u16)).to_be_bytes()
    }

    /// What a resolver at the far end sends back: `answer` to a datagram, the handshake to a SYN.
    fn resolver_reply(packet: &[u8]) -> Option<Vec<u8>> {
        let (ip, l4) = packet.split_at_checked(20)?;
        let protocol = ip[9];
        let mut reply = [&l4[2..4], &l4[..2]].concat();
        let checksum_at = match protocol {
            17 => {
                reply.extend_from_slice(&[0, 14, 0, 0]);
                reply.extend_from_slice(b"answer");
                6
            }
            6 if l4[13] & 0x12 == 0x02 => {
                let seq = u32::from_be_bytes(l4[4..8].try_into().ok()?);
                reply.extend_from_slice(&1000u32.to_be_bytes());
                reply.extend_from_slice(&seq.wrapping_add(1).to_be_bytes());
                reply.extend_from_slice(&[0x50, 0x12, 0xff, 0xff, 0, 0, 0, 0]);
                16
            }
            _ => return None,
        };
        let length = u16::try_from(reply.len()).ok()?;
        let pseudo = [
            &ip[16..20],
            &ip[12..16],
            &[0, protocol],
            &length.to_be_bytes(),
        ]
        .concat();
        let sum = checksum(&[&pseudo, &reply]);
        reply[checksum_at..checksum_at + 2].copy_from_slice(&sum);
        let mut out = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, protocol, 0, 0];
        out[2..4].copy_from_slice(&(length + 20).to_be_bytes());
        out.extend_from_slice(&ip[16..20]);
        out.extend_from_slice(&ip[12..16]);
        let sum = checksum(&[&out]);
        out[10..12].copy_from_slice(&sum);
        out.extend_from_slice(&reply);
        Some(out)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_nodes_dials_to_the_tailnet_leave_through_its_stack_over_udp_and_tcp() {
        const RESOLVER: &str = "100.64.0.9:53";
        let limit = Some(Duration::from_secs(5));
        let tracked = crate::testing::Tracked::new();
        let (start, _slot, _attempt, node_tasks) =
            test_start_fixture("ts-dial", PathBuf::new(), &tracked.tasks);
        let (bridge, _desired) = Bridge::new(start, &node_tasks);
        assert_eq!(
            bridge.conns().open(Through::Tailnet, true, RESOLVER, limit),
            None,
            "no addresses yet, so nothing to dial from"
        );

        let state = Arc::new(crate::launch::tests::MockState::default());
        let (sent_tx, mut sent) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        *lock(&state.on_send) = Some(Box::new(move |packet: &[u8]| {
            let _ = sent_tx.send(packet.to_vec());
        }));
        let node = NodeSlot::new_for_test(crate::launch::ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state,
                rx_taken: false,
            },
        ));
        let wake = Arc::new(Notify::new());
        let frames = Arc::new(Mutex::new(Vec::new()));
        let rx = Box::new(FramesRx {
            wake: wake.clone(),
            frames: frames.clone(),
        });
        let _active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            rx,
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &CancellationToken::new(),
        );
        let (query_tx, query_seen) = tokio::sync::oneshot::channel();
        let resolver = tokio::spawn(async move {
            let mut query_tx = Some(query_tx);
            while let Some(packet) = sent.recv().await {
                assert_eq!(packet[12..20], [100, 64, 0, 2, 100, 64, 0, 9]);
                if packet.ends_with(b"query")
                    && let Some(seen) = query_tx.take()
                {
                    let _ = seen.send(packet[9]);
                }
                if let Some(reply) = resolver_reply(&packet) {
                    lock(&frames).push(reply);
                    wake.notify_one();
                }
            }
        });

        let node_side = bridge.clone();
        tokio::task::spawn_blocking(move || {
            let conns = node_side.conns();
            let udp = conns
                .open(Through::Tailnet, true, RESOLVER, limit)
                .expect("a UDP session in the tailnet");
            assert!(matches!(settled::status(conns, udp), Io::Done(0)));
            assert!(matches!(
                settled::write(conns, udp, b"question", RESOLVER),
                Io::Done(8)
            ));
            let (mut buf, mut from) = ([0; 64], [0; 64]);
            let (io, from_len) = settled::read(conns, udp, &mut buf, &mut from);
            assert!(matches!(io, Io::Done(6)));
            assert_eq!(&buf[..6], b"answer");
            assert_eq!(&from[..from_len], RESOLVER.as_bytes());
            conns.close(udp);

            let tcp = conns
                .open(Through::Tailnet, false, RESOLVER, limit)
                .expect("a TCP stream in the tailnet");
            assert!(matches!(settled::status(conns, tcp), Io::Done(0)));
            assert!(matches!(
                settled::write(conns, tcp, b"query", ""),
                Io::Done(5)
            ));
        })
        .await
        .unwrap();
        let protocol = tokio::time::timeout(Duration::from_secs(5), query_seen)
            .await
            .expect("the stream's bytes reach the tailnet")
            .unwrap();
        assert_eq!(protocol, 6);
        bridge.conns().close_all();
        resolver.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_udp_session_in_the_tailnet_fails_when_its_stack_is_replaced() {
        let wait = Duration::from_secs(5);
        let tracked = crate::testing::Tracked::new();
        let (start, _slot, _attempt, node_tasks) =
            test_start_fixture("ts-replaced", PathBuf::new(), &tracked.tasks);
        let (bridge, _desired) = Bridge::new(start, &node_tasks);
        let node = NodeSlot::new_for_test(crate::launch::ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: Arc::new(crate::launch::tests::MockState::default()),
                rx_taken: false,
            },
        ));
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(FramesRx {
                wake: Arc::new(Notify::new()),
                frames: Arc::default(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &CancellationToken::new(),
        );
        let node_side = bridge.clone();
        let session = tokio::task::spawn_blocking(move || {
            node_side
                .conns()
                .open(Through::Tailnet, true, "100.64.0.9:53", Some(wait))
        })
        .await
        .unwrap()
        .expect("a UDP session in the tailnet");
        drop(active);

        let node_side = bridge.clone();
        tokio::task::spawn_blocking(move || {
            let conns = node_side.conns();
            let (mut buf, mut from) = ([0; 64], [0; 64]);
            let (io, _) = settled::read(conns, session, &mut buf, &mut from);
            assert!(matches!(io, Io::Failed), "the session must not wait on");
            conns.close(session);
        })
        .await
        .unwrap();
        bridge.conns().close_all();
    }

    /// A segment from 100.64.0.9:50000 to port 1 of 100.64.0.2.
    fn from_peer(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ends = [100, 64, 0, 9, 100, 64, 0, 2];
        let mut tcp = [50_000u16.to_be_bytes(), 1u16.to_be_bytes()].concat();
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let length = u16::try_from(tcp.len()).unwrap();
        let sum = checksum(&[&ends, &[0, 6], &length.to_be_bytes(), &tcp]);
        tcp[16..18].copy_from_slice(&sum);
        let mut out = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 6, 0, 0];
        out[2..4].copy_from_slice(&(length + 20).to_be_bytes());
        out.extend_from_slice(&ends);
        let sum = checksum(&[&out]);
        out[10..12].copy_from_slice(&sum);
        out.extend_from_slice(&tcp);
        out
    }

    /// A node whose stack on 100.64.0.2 a peer at 100.64.0.9 sends to.
    struct PeerSide {
        bridge: Arc<Bridge>,
        sent: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        served: tokio::sync::mpsc::UnboundedReceiver<(i64, SocketAddr, SocketAddr)>,
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
        wake: Arc<Notify>,
        _active: crate::launch::ActiveStack,
        _tracked: crate::testing::Tracked,
    }

    impl PeerSide {
        fn new(name: &str) -> PeerSide {
            let tracked = crate::testing::Tracked::new();
            let (start, _slot, _attempt, node_tasks) =
                test_start_fixture(name, PathBuf::new(), &tracked.tasks);
            let (bridge, _desired) = Bridge::new(start, &node_tasks);
            let state = Arc::new(crate::launch::tests::MockState::default());
            let (sent_tx, sent) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            *lock(&state.on_send) = Some(Box::new(move |packet: &[u8]| {
                let _ = sent_tx.send(packet.to_vec());
            }));
            let (served_tx, served) = tokio::sync::mpsc::unbounded_channel();
            *lock(&state.on_peerapi) = Some(served_tx);
            let node = NodeSlot::new_for_test(crate::launch::ManagedNode::Mock(
                crate::launch::tests::MockNode {
                    state,
                    rx_taken: false,
                },
            ));
            let wake = Arc::new(Notify::new());
            let frames = Arc::new(Mutex::new(Vec::new()));
            let rx = Box::new(FramesRx {
                wake: wake.clone(),
                frames: frames.clone(),
            });
            let active = crate::launch::ActiveStack::wire(
                bridge.clone(),
                node,
                rx,
                vec![IpAddr::from([100, 64, 0, 2])],
                &tracked.tasks,
                &CancellationToken::new(),
            );
            PeerSide {
                bridge,
                sent,
                served,
                frames,
                wake,
                _active: active,
                _tracked: tracked,
            }
        }

        fn deliver(&self, packet: Vec<u8>) {
            lock(&self.frames).push(packet);
            self.wake.notify_one();
        }

        /// Opens a connection to the `PeerAPI` and sends `data` on it.
        async fn connect(&mut self, data: &[u8]) {
            self.deliver(from_peer(100, 0, 0x02, b""));
            let syn_ack = tokio::time::timeout(Duration::from_secs(5), self.sent.recv())
                .await
                .expect("the SYN is answered")
                .unwrap();
            assert_eq!(syn_ack[33] & 0x16, 0x12, "accepted, not reset");
            let isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
            self.deliver(from_peer(101, isn.wrapping_add(1), 0x18, data));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peers_connection_to_the_nodes_peerapi_is_handed_to_the_node() {
        let wait = Duration::from_secs(5);
        let mut peer = PeerSide::new("ts-peerapi");
        peer.connect(b"request").await;
        let (conn, remote, local) = tokio::time::timeout(wait, peer.served.recv())
            .await
            .expect("the node is handed the connection")
            .unwrap();
        assert_eq!(remote, "100.64.0.9:50000".parse().unwrap());
        assert_eq!(local, "100.64.0.2:1".parse().unwrap());

        let node_side = peer.bridge.clone();
        tokio::task::spawn_blocking(move || {
            let conns = node_side.conns();
            let mut buf = [0; 64];
            assert!(matches!(
                settled::read(conns, conn, &mut buf, &mut []).0,
                Io::Done(7)
            ));
            assert_eq!(&buf[..7], b"request");
            assert!(matches!(
                settled::write(conns, conn, b"response", ""),
                Io::Done(8)
            ));
        })
        .await
        .unwrap();
        tokio::time::timeout(wait, async {
            while !peer.sent.recv().await.unwrap().ends_with(b"response") {}
        })
        .await
        .expect("the node's answer reaches the peer");
        peer.bridge.conns().close_all();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn opening_returns_before_the_dial_and_closing_ends_it() {
        let mut peer = PeerSide::new("ts-dial-close");
        let node_side = peer.bridge.clone();
        let (conn, took) = tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            let conn = node_side
                .conns()
                .open(Through::Tailnet, false, "100.64.0.9:80", None);
            (conn, started.elapsed())
        })
        .await
        .unwrap();
        let conn = conn.expect("a dial the node may make");
        assert!(took < Duration::from_millis(200), "open waited {took:?}");
        let syn = tokio::time::timeout(Duration::from_secs(5), peer.sent.recv())
            .await
            .expect("the dial sends its SYN")
            .unwrap();
        assert_eq!(
            syn[33] & 0x12,
            0x02,
            "a SYN, which the peer leaves unanswered"
        );
        let waker = concord_tsnet::test_waker(conn);
        assert!(matches!(
            peer.bridge.conns().status(conn, waker),
            Io::Pending
        ));

        let dialing = peer._tracked.tracker.len();
        peer.bridge.conns().close(conn);
        assert!(concord_tsnet::wait_wake(conn, Duration::from_secs(1)));
        assert!(matches!(
            peer.bridge.conns().status(conn, waker),
            Io::Closed
        ));
        tokio::time::timeout(Duration::from_secs(1), async {
            while peer._tracked.tracker.len() >= dialing {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("closing the conn ends its dial");
        peer.bridge.conns().close_all();
    }

    struct TestSimpleRx {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for TestSimpleRx {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_inline_borrows_panic_unwind_and_idle_seal_f265() {
        if !INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-multi", &tracked.tasks);
        let (e1_tx, e1_rx) = std_mpsc::sync_channel(1);
        let (r1_tx, r1_rx) = std_mpsc::sync_channel(1);
        let (e2_tx, e2_rx) = std_mpsc::sync_channel(1);
        let (r2_tx, r2_rx) = std_mpsc::sync_channel(1);
        let r1_rx = Arc::new(Mutex::new(r1_rx));
        let r2_rx = Arc::new(Mutex::new(r2_rx));
        let count = Arc::new(AtomicUsize::new(0));
        bridge.set_before_inline(move || {
            let idx = count.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                let _ = e1_tx.try_send(());
                let _ = lock(&r1_rx).recv_timeout(Duration::from_secs(5));
                panic!("simulated panic inside inline RX callback");
            } else if idx == 1 {
                let _ = e2_tx.try_send(());
                let _ = lock(&r2_rx).recv_timeout(Duration::from_secs(5));
            }
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node.clone(),
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        let _tunnel = active.tunnel().clone();
        assert!(!bridge.is_inline_idle());

        let b1 = bridge.clone();
        let t1 = std::thread::spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b1.readable()))
        });
        e1_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let b2 = bridge.clone();
        let t2 = std::thread::spawn(move || b2.readable());
        e2_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(bridge.inline_in_flight(), 2);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let stop_task = tokio::spawn(async move { active.teardown(Duration::from_secs(2)).await });
        contended_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Thread 1 unwinds via panic: in_flight drops 2 -> 1, DirectRx stays open until Thread 2
        // exits, AND readable_wake() is still notified despite the unwind.
        let wake = bridge.readable_wake();
        let wake_wait = wake.notified();
        tokio::pin!(wake_wait);
        assert!(!wake_wait.as_mut().enable());
        r1_tx.send(()).unwrap();
        assert!(t1.join().unwrap().is_err());
        tokio::time::timeout(Duration::from_secs(1), wake_wait)
            .await
            .expect("panic unwind inside readable() must still notify driver wakeup");
        assert_eq!(bridge.inline_in_flight(), 1);
        assert!(!closed.load(Ordering::SeqCst));
        assert!(!stop_task.is_finished());

        r2_tx.send(()).unwrap();
        t2.join().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), stop_task)
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert!(closed.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_teardown_timeout_racing_last_borrow_still_stops_and_closes_rx_f265() {
        if !INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-idle-race", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        bridge.set_before_inline(move || {
            let _ = entered_tx.try_send(());
            let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 3])],
            &tracked.tasks,
            &launch_stop,
        );

        let (cb_done_tx, cb_done_rx) = std_mpsc::sync_channel(1);
        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || {
            b_cb.readable();
            let _ = cb_done_tx.try_send(());
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Right after teardown gives up waiting for the cold task, release the last borrow so
        // `in_flight` drains (`3 -> 1`) while nothing but the cold task waits for it.
        let b_hook = Arc::downgrade(&bridge);
        let cb_done_rx = Arc::new(Mutex::new(cb_done_rx));
        bridge.set_on_detach_timed_out(move || {
            release_tx.send(()).unwrap();
            lock(&cb_done_rx)
                .recv_timeout(Duration::from_secs(2))
                .expect("last borrow did not finish after the teardown timeout");
            let bridge = b_hook.upgrade().expect("bridge alive during teardown");
            assert!(
                bridge.is_inline_drained() || bridge.is_inline_idle(),
                "last borrow must have drained in_flight"
            );
        });

        let res = active.teardown(Duration::from_millis(20)).await;
        cb_thread.join().unwrap();
        assert!(res.is_none(), "timed-out teardown must never return rx");
        tracked.tracker.close();
        tokio::time::timeout(Duration::from_secs(2), tracked.tracker.wait())
            .await
            .expect("tracker did not drain after the drained-raced stop");
        assert!(bridge.is_inline_idle());
        assert!(
            closed.load(Ordering::SeqCst),
            "drained-raced stop must still fire StopHandle and close DirectRx"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_inline_callbacks_drain_and_allow_a_new_stack() {
        if !INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-leaf-lock", &tracked.tasks);
        let (e1_tx, e1_rx) = std_mpsc::sync_channel(1);
        let (r1_tx, r1_rx) = std_mpsc::sync_channel(1);
        let (e2_tx, e2_rx) = std_mpsc::sync_channel(1);
        let (r2_tx, r2_rx) = std_mpsc::sync_channel(1);
        let r1_rx = Arc::new(Mutex::new(r1_rx));
        let r2_rx = Arc::new(Mutex::new(r2_rx));
        let idx = Arc::new(AtomicUsize::new(0));
        bridge.set_before_inline(move || match idx.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let _ = e1_tx.try_send(());
                let _ = lock(&r1_rx).recv_timeout(Duration::from_secs(5));
            }
            1 => {
                let _ = e2_tx.try_send(());
                let _ = lock(&r2_rx).recv_timeout(Duration::from_secs(5));
            }
            _ => {}
        });

        let closed1 = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active1 = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node.clone(),
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed1.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );

        let b1 = bridge.clone();
        let t1 = std::thread::spawn(move || b1.readable());
        e1_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let b2 = bridge.clone();
        let t2 = std::thread::spawn(move || b2.readable());
        e2_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second concurrent callback must not block on first callback's leaf lock");
        assert_eq!(bridge.inline_in_flight(), 2);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let td1 = tokio::spawn(async move { active1.teardown(Duration::from_secs(2)).await });
        contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("begin_detach must not block while callbacks are in flight");

        assert!(!closed1.load(Ordering::SeqCst));
        r1_tx.send(()).unwrap();
        t1.join().unwrap();
        assert!(!closed1.load(Ordering::SeqCst));
        r2_tx.send(()).unwrap();
        t2.join().unwrap();
        let rx_back = tokio::time::timeout(Duration::from_secs(2), td1)
            .await
            .unwrap()
            .unwrap();
        assert!(rx_back.is_some());
        assert!(closed1.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());

        let closed2 = Arc::new(AtomicBool::new(false));
        let active2 = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed2.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 3])],
            &tracked.tasks,
            &launch_stop,
        );
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                active2.teardown(Duration::from_secs(2))
            )
            .await
            .unwrap()
            .is_some()
        );
        assert!(closed2.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_stack_teardown_drop_mid_wait_triggers_stop_on_drop_even_with_held_tunnel() {
        if !INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-stop-on-drop", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        let paused_once = Arc::new(AtomicBool::new(false));
        bridge.set_before_inline(move || {
            if !paused_once.swap(true, Ordering::SeqCst) {
                let _ = entered_tx.try_send(());
                let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
            }
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: bridge.readable_wake(),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        // Keep an external Arc<Tunnel> alive so Tunnel::drop cannot fire; only StopOnDrop can.
        let held_tunnel = active.tunnel().clone();

        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || b_cb.readable());
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let teardown_task =
            tokio::spawn(async move { active.teardown(Duration::from_secs(5)).await });
        contended_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Cancel teardown while it waits for the borrow and external `held_tunnel` is still alive:
        // StopOnDrop must take over the wait without blocking or closing DirectRx early.
        teardown_task.abort();
        let _ = teardown_task.await;
        assert!(!closed.load(Ordering::SeqCst));
        assert_eq!(bridge.inline_in_flight(), 1);

        release_tx.send(()).unwrap();
        cb_thread.join().unwrap();
        tokio::time::timeout(Duration::from_secs(2), held_tunnel.driver.wait_exited())
            .await
            .expect("StopOnDrop deferred cleanup did not stop driver after borrow exit");
        assert!(closed.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());
        drop(held_tunnel);
    }
}
