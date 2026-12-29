use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::Tasks;
use concord_common::mesh::CONTROL_TIMEOUT;
#[cfg(test)]
use concord_common::sync::lock;
use concord_proxy::stack::{DirectRx, RxReturn};
use concord_tsnet::{Library, Node};
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::inbox::RingRx;
use super::slot::{ExitReason, SlotEvent, TailnetSlot, TunnelUpdate};
use super::tunnel::{Bridge, DesiredStack, Start, StopRequest, Tunnel, VersionedTarget};
pub(crate) use crate::attempt::{Attempt, AttemptExit, AttemptExitSlot, NodeSlot};

const SWAP_GRACE: Duration = Duration::from_secs(5);

pub(super) trait NodeOps: Send + 'static {
    fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize;
    fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>>;
    fn query_dns(&self, id: u64, query: &[u8]) -> bool;
    fn control(&self, id: u64, request: &str) -> bool;
    fn serve_peerapi(&self, conn: i64, remote: SocketAddr, local: SocketAddr) -> bool;
    fn link_changed(&self);
}

impl NodeOps for Node {
    fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
        Node::send_gso(self, packets)
    }

    fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
        Node::take_rx_ring(self).map(|ring| Box::new(RingRx::new(ring, wake)) as Box<dyn DirectRx>)
    }

    fn query_dns(&self, id: u64, query: &[u8]) -> bool {
        Node::query_dns(self, id, query)
    }

    fn control(&self, id: u64, request: &str) -> bool {
        Node::control(self, id, request)
    }

    fn serve_peerapi(&self, conn: i64, remote: SocketAddr, local: SocketAddr) -> bool {
        Node::serve_peerapi(self, conn, remote, local)
    }

    fn link_changed(&self) {
        Node::link_changed(self);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type StubDnsHandler = Arc<dyn Fn(u64, &[u8], &Bridge) -> bool + Send + Sync>;

pub(super) enum ManagedNode {
    Real(Node),
    #[cfg(any(test, feature = "test-support"))]
    Stub {
        _guard: Box<dyn Send + 'static>,
        sent_packets: Option<Arc<std::sync::atomic::AtomicUsize>>,
        dns: Option<(Arc<Bridge>, StubDnsHandler)>,
    },
    #[cfg(test)]
    Mock(tests::MockNode),
}

#[cfg(any(test, feature = "test-support"))]
struct NoopRx(Arc<Notify>);

#[cfg(any(test, feature = "test-support"))]
impl DirectRx for NoopRx {
    fn open(&mut self) {}
    fn close(&mut self) {}
    fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
    fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }
    fn wake(&self) -> Arc<Notify> {
        self.0.clone()
    }
}

impl NodeOps for ManagedNode {
    fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
        match self {
            Self::Real(node) => NodeOps::send_gso(node, packets),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub { sent_packets, .. } => {
                let count = packets.into_iter().count();
                if let Some(counter) = sent_packets {
                    counter.fetch_add(count, std::sync::atomic::Ordering::SeqCst);
                }
                count
            }
            #[cfg(test)]
            Self::Mock(node) => node.send_gso(packets),
        }
    }

    fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
        match self {
            Self::Real(node) => node.take_rx(wake),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub { .. } => Some(Box::new(NoopRx(wake))),
            #[cfg(test)]
            Self::Mock(node) => node.take_rx(wake),
        }
    }

    fn query_dns(&self, id: u64, query: &[u8]) -> bool {
        match self {
            Self::Real(node) => node.query_dns(id, query),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub {
                dns: Some((bridge, handler)),
                ..
            } => handler(id, query, bridge),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub { dns: None, .. } => false,
            #[cfg(test)]
            Self::Mock(node) => node.query_dns(id, query),
        }
    }

    fn control(&self, id: u64, request: &str) -> bool {
        match self {
            Self::Real(node) => node.control(id, request),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub { .. } => false,
            #[cfg(test)]
            Self::Mock(node) => node.control(id, request),
        }
    }

    fn serve_peerapi(&self, conn: i64, remote: SocketAddr, local: SocketAddr) -> bool {
        match self {
            Self::Real(node) => node.serve_peerapi(conn, remote, local),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub { .. } => false,
            #[cfg(test)]
            Self::Mock(node) => node.serve_peerapi(conn, remote, local),
        }
    }

    fn link_changed(&self) {
        match self {
            Self::Real(node) => node.link_changed(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Stub { .. } => {}
            #[cfg(test)]
            Self::Mock(node) => node.link_changed(),
        }
    }
}

/// FFI node handle and Bridge reference for a running attempt. Owns no separate `stop` token or
/// `CloseTicket`: both live exclusively on the attempt's `Attempt` / `NodeSlot`.
pub(super) struct Launch {
    bridge: Arc<Bridge>,
    node: Arc<NodeSlot>,
}

impl Launch {
    pub(super) fn spawn(
        mut start: Start,
        lib: &'static Library,
        tasks: &Tasks,
    ) -> io::Result<Arc<Self>> {
        let config = std::mem::take(&mut start.config);
        Self::spawn_with(start, tasks, |bridge| {
            Node::start(lib, &config, bridge.clone())
                .map(ManagedNode::Real)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
        })
        .map(|(launch, _)| launch)
    }

    pub(super) fn spawn_with<F>(
        start: Start,
        tasks: &Tasks,
        create: F,
    ) -> io::Result<(Arc<Self>, Arc<Bridge>)>
    where
        F: FnOnce(&Arc<Bridge>) -> io::Result<ManagedNode>,
    {
        Self::spawn_with_grace(start, tasks, SWAP_GRACE, create)
    }

    pub(super) fn spawn_with_grace<F>(
        start: Start,
        tasks: &Tasks,
        swap_grace: Duration,
        create: F,
    ) -> io::Result<(Arc<Self>, Arc<Bridge>)>
    where
        F: FnOnce(&Arc<Bridge>) -> io::Result<ManagedNode>,
    {
        let (bridge, desired) = Bridge::new(start, tasks);
        let attempt = bridge.attempt().clone();
        attempt.node.launch(|| create(&bridge))?;
        let launch = Self::spawn_supervise(bridge.clone(), desired, tasks, swap_grace);
        Ok((launch, bridge))
    }

    fn spawn_supervise(
        bridge: Arc<Bridge>,
        desired: watch::Receiver<VersionedTarget>,
        tasks: &Tasks,
        swap_grace: Duration,
    ) -> Arc<Self> {
        let attempt = bridge.attempt().clone();
        let exit_guard = bridge
            .take_exit()
            .expect("AttemptExit already consumed before supervise")
            .into_supervisor();
        let launch = Arc::new(Launch {
            bridge: bridge.clone(),
            node: attempt.node.clone(),
        });
        let owner = tasks.clone();
        tasks.spawn_to_end(supervise(
            bridge,
            attempt.node,
            desired,
            owner,
            attempt.stop,
            swap_grace,
            exit_guard,
        ));
        launch
    }

    pub(super) fn last_complaint(&self) -> Option<String> {
        self.bridge.last_complaint()
    }

    pub(super) fn link_changed(&self) {
        let _ = self.node.with(NodeOps::link_changed);
    }

    pub(super) fn leave_run(&self) {
        self.bridge.leave_run();
    }

    pub(super) async fn control(
        self: &Arc<Self>,
        tasks: &Tasks,
        request: String,
    ) -> io::Result<String> {
        let deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
        self.control_until(tasks, deadline, move |_| request).await
    }

    /// Ends with the node's answer or with the attempt, and with no wait of ours: a node that
    /// has taken a logout goes on with it, so the node is what bounds it.
    pub(super) async fn logout(self: &Arc<Self>, tasks: &Tasks) -> io::Result<()> {
        let (id, rx) = self.bridge.next_control();
        let _cancel = CancelControl(self.bridge.clone(), id);
        let launch = self.clone();
        let answered = async move {
            let request = crate::control::logout(CONTROL_TIMEOUT);
            let submit = move || launch.node.with(|node| node.control(id, &request));
            if !matches!(tasks.spawn_blocking(submit).await, Ok(Ok(true))) {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            match rx.await {
                Ok(reply) => reply.map(drop),
                Err(_) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            }
        };
        tokio::select! {
            res = answered => res,
            () = self.bridge.attempt().stop.cancelled() => {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
    }

    /// The request stays registered only as long as this future. The node gate and the FFI submit
    /// run on a blocking worker so `deadline` bounds the caller's wait while the gate is held; the
    /// worker itself is not cancelled.
    pub(super) async fn control_until(
        self: &Arc<Self>,
        tasks: &Tasks,
        deadline: tokio::time::Instant,
        build_req: impl FnOnce(Duration) -> String + Send + 'static,
    ) -> io::Result<String> {
        let (id, rx) = self.bridge.next_control();
        let _cancel = CancelControl(self.bridge.clone(), id);
        let launch = self.clone();
        blocking_until(tasks, deadline, move || {
            launch.admit_control(id, deadline, build_req)
        })
        .await?;
        await_control(rx, deadline).await
    }

    fn admit_control(
        &self,
        id: u64,
        deadline: tokio::time::Instant,
        build_req: impl FnOnce(Duration) -> String,
    ) -> io::Result<()> {
        self.node.with(|node| {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            node.control(id, &build_req(left))
                .then_some(())
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
        })??;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn pending_control_count(&self) -> usize {
        self.bridge.pending_control_count()
    }
}

pub(super) async fn blocking_until<T: Send + 'static>(
    tasks: &Tasks,
    deadline: tokio::time::Instant,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    match tokio::time::timeout_at(deadline, tasks.spawn_blocking(work)).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

struct CancelControl(Arc<Bridge>, u64);

impl Drop for CancelControl {
    fn drop(&mut self) {
        self.0.cancel_control(self.1);
    }
}

async fn await_control(
    rx: oneshot::Receiver<io::Result<String>>,
    deadline: tokio::time::Instant,
) -> io::Result<String> {
    if tokio::time::Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    match tokio::time::timeout_at(deadline, rx).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(_)) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

/// Requests the stop when an `ActiveStack` is dropped without `teardown` (e.g. mid-Phase-1
/// cancellation); other holders of the `Tunnel` may outlive it.
struct StopOnDrop(Arc<Tunnel>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        drop(self.0.request_stop());
    }
}

/// One live userspace stack and its send task, bundled so teardown stops the stack, awaits the
/// send task, and reclaims exclusive ownership of `DirectRx` before another stack opens it.
pub(super) struct ActiveStack {
    tunnel: Arc<Tunnel>,
    send: tokio::task::JoinHandle<()>,
    send_done: oneshot::Receiver<io::Result<()>>,
    rx_return: RxReturn,
    _stop_on_drop: StopOnDrop,
}

impl ActiveStack {
    pub(super) fn wire(
        bridge: Arc<Bridge>,
        node: Arc<NodeSlot>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
        stop: &CancellationToken,
    ) -> Self {
        let (tunnel, send, send_done, rx_return) =
            Tunnel::wire(bridge, node, rx, addrs, tasks, stop);
        let stop_on_drop = StopOnDrop(tunnel.clone());
        Self {
            tunnel,
            send,
            send_done,
            rx_return,
            _stop_on_drop: stop_on_drop,
        }
    }

    #[cfg(test)]
    pub(super) fn tunnel(&self) -> &Arc<Tunnel> {
        &self.tunnel
    }

    async fn exited(&mut self) -> ExitReason {
        tokio::select! {
            biased;
            () = self.tunnel.wait_driver_exited() => ExitReason::StackDriverEnded,
            res = &mut self.send_done => match res {
                Ok(Err(err)) => ExitReason::SendLoopFailed(err.to_string()),
                _ => ExitReason::SendLoopFailed("tailscale send loop exited".into()),
            },
        }
    }

    pub(super) async fn teardown(self, swap_grace: Duration) -> Option<Box<dyn DirectRx>> {
        let deadline = tokio::time::Instant::now() + swap_grace;
        if !self.detach(deadline, swap_grace).await {
            return None;
        }
        self.reclaim(deadline, swap_grace).await
    }

    /// Requests the stop and waits, until `deadline`, for in-flight inline borrows to exit and
    /// the stop to fire. On timeout the cold task still fires it after the last borrow exits.
    async fn detach(&self, deadline: tokio::time::Instant, swap_grace: Duration) -> bool {
        let cold = match self.tunnel.request_stop() {
            StopRequest::Fired => return true,
            StopRequest::Draining(cold) => cold,
            StopRequest::Repeated => return false,
        };
        match tokio::time::timeout_at(deadline, cold).await {
            Ok(Ok(())) => return true,
            Ok(Err(_)) => {}
            Err(_) => {
                #[cfg(test)]
                self.tunnel.bridge().notify_detach_timed_out();
            }
        }
        tracing::warn!(
            "[Tailscale]({}) detach not confirmed within {}s; deferring cleanup",
            self.tunnel.bridge().name(),
            swap_grace.as_secs()
        );
        false
    }

    /// Waits, until `deadline`, for the send task, the driver and the returned ring.
    async fn reclaim(
        self,
        deadline: tokio::time::Instant,
        swap_grace: Duration,
    ) -> Option<Box<dyn DirectRx>> {
        await_teardown(
            self.tunnel.bridge().name(),
            self.send,
            self.tunnel.wait_driver_stopped_until(deadline),
            self.rx_return,
            deadline,
            swap_grace,
        )
        .await
    }
}

async fn await_teardown(
    name: &str,
    mut send: tokio::task::JoinHandle<()>,
    stop_done: impl std::future::Future<Output = bool>,
    rx_return: RxReturn,
    deadline: tokio::time::Instant,
    swap_grace: Duration,
) -> Option<Box<dyn DirectRx>> {
    let send_done = tokio::time::timeout_at(deadline, &mut send);
    let rx_done = tokio::time::timeout_at(deadline, rx_return);
    let (send_res, stopped, rx_res) = tokio::join!(send_done, stop_done, rx_done);
    let send_ok = match send_res {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            tracing::warn!("[Tailscale]({name}) stack send task ended abnormally: {err}");
            false
        }
        Err(_) => {
            tracing::warn!(
                "[Tailscale]({name}) stack send task did not stop within {}s; aborting",
                swap_grace.as_secs()
            );
            send.abort();
            false
        }
    };
    if !send_ok {
        return None;
    }
    if !stopped {
        tracing::warn!(
            "[Tailscale]({name}) stack RX driver did not finish stop within {}s",
            swap_grace.as_secs()
        );
        return None;
    }
    match rx_res {
        Ok(Ok(rx)) => rx,
        Ok(Err(_)) => None,
        Err(_) => {
            tracing::warn!(
                "[Tailscale]({name}) stack RX driver did not return ring within {}s",
                swap_grace.as_secs()
            );
            None
        }
    }
}

enum Reclaim {
    Idle,
    Returned,
    Exit(ExitReason),
}

async fn reclaim_active(
    active: &mut Option<ActiveStack>,
    bridge: &Bridge,
    rx_slot: &mut Option<Box<dyn DirectRx>>,
    stop: &CancellationToken,
    swap_grace: Duration,
    lost_msg: &'static str,
) -> Reclaim {
    let Some(old) = active.take() else {
        return Reclaim::Idle;
    };
    match old.teardown(swap_grace).await {
        Some(rx) => {
            *rx_slot = Some(rx);
            if stop.is_cancelled() {
                Reclaim::Exit(ExitReason::SupervisorDropped)
            } else {
                Reclaim::Returned
            }
        }
        None => {
            *rx_slot = None;
            tracing::warn!("[Tailscale]({}) {lost_msg}; failing node", bridge.name());
            Reclaim::Exit(ExitReason::HandoverLost(lost_msg))
        }
    }
}

enum SuperviseWake {
    Stop,
    StackExited(ExitReason),
    Desired,
}

async fn await_supervise_wake(
    stop: &CancellationToken,
    active: Option<&mut ActiveStack>,
    desired: &mut watch::Receiver<VersionedTarget>,
) -> SuperviseWake {
    let wait_stack = async {
        match active {
            Some(stack) => stack.exited().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        () = stop.cancelled() => SuperviseWake::Stop,
        reason = wait_stack => SuperviseWake::StackExited(reason),
        Ok(()) = desired.changed() => SuperviseWake::Desired,
    }
}

fn declare_supervise_fail(
    slot: &TailnetSlot,
    bridge: &Bridge,
    generation: u64,
    reason: ExitReason,
) {
    let _ = slot.apply(SlotEvent::Fail {
        attempt_id: bridge.attempt().id,
        generation,
        reason,
    });
}

async fn supervise(
    bridge: Arc<Bridge>,
    node: Arc<NodeSlot>,
    mut desired: watch::Receiver<VersionedTarget>,
    tasks: Tasks,
    stop: CancellationToken,
    swap_grace: Duration,
    exit_guard: AttemptExit,
) {
    if stop.is_cancelled() {
        exit_guard.finish(ExitReason::SupervisorDropped);
        return;
    }
    let (slot, generation) = bridge.slot();
    let mut rx_slot = match node.with_mut(|n| n.take_rx(bridge.readable_wake())) {
        Ok(Some(rx)) => Some(rx),
        Ok(None) => {
            tracing::warn!(
                "[Tailscale]({}) RX ring unavailable; failing node",
                bridge.name()
            );
            exit_guard.finish(ExitReason::RxRingUnavailable);
            return;
        }
        Err(_) => {
            exit_guard.finish(ExitReason::SupervisorDropped);
            return;
        }
    };
    let mut active: Option<ActiveStack> = None;
    let reason: ExitReason = loop {
        #[cfg(test)]
        {
            let pause = lock(&bridge.supervise_pause).take();
            if let Some((entered, release)) = pause {
                entered.notify_one();
                release.notified().await;
            }
        }
        let (target_ver, target) = desired.borrow_and_update().clone();
        match target {
            DesiredStack::Idle => {}
            DesiredStack::NeedsLogin(_) => {
                match reclaim_active(
                    &mut active,
                    &bridge,
                    &mut rx_slot,
                    &stop,
                    swap_grace,
                    "RX ring handover failed during login teardown",
                )
                .await
                {
                    Reclaim::Idle => {}
                    Reclaim::Returned => continue,
                    Reclaim::Exit(why) => break why,
                }
            }
            DesiredStack::Run(addrs) => {
                let tunnel = if let Some(current) = active.as_ref()
                    && current.tunnel.addrs() == addrs.as_slice()
                    && current.tunnel.usable()
                {
                    current.tunnel.clone()
                } else {
                    match reclaim_active(
                        &mut active,
                        &bridge,
                        &mut rx_slot,
                        &stop,
                        swap_grace,
                        "RX ring handover failed during stack swap",
                    )
                    .await
                    {
                        Reclaim::Idle => {}
                        Reclaim::Returned => continue,
                        Reclaim::Exit(why) => break why,
                    }
                    if stop.is_cancelled() {
                        break ExitReason::SupervisorDropped;
                    }
                    let Some(rx) = rx_slot.take() else {
                        tracing::warn!(
                            "[Tailscale]({}) RX ring unavailable; failing node",
                            bridge.name()
                        );
                        break ExitReason::RxRingUnavailable;
                    };
                    let next =
                        ActiveStack::wire(bridge.clone(), node.clone(), rx, addrs, &tasks, &stop);
                    let tunnel = next.tunnel.clone();
                    active = Some(next);
                    tunnel
                };
                let _ = slot.apply(SlotEvent::Tunnel {
                    generation,
                    target_ver,
                    update: TunnelUpdate::Ready(tunnel),
                });
            }
        }
        match await_supervise_wake(&stop, active.as_mut(), &mut desired).await {
            SuperviseWake::Stop => break ExitReason::SupervisorDropped,
            SuperviseWake::StackExited(why) => {
                tracing::warn!(
                    "[Tailscale]({}) active stack exited: {why:?}; failing generation",
                    bridge.name()
                );
                break why;
            }
            SuperviseWake::Desired => {}
        }
    };
    finish_supervise_exit(
        slot, &bridge, generation, active, swap_grace, exit_guard, reason,
    )
    .await;
    drop(rx_slot);
}

async fn finish_supervise_exit(
    slot: &TailnetSlot,
    bridge: &Bridge,
    generation: u64,
    active: Option<ActiveStack>,
    swap_grace: Duration,
    exit_guard: AttemptExit,
    reason: ExitReason,
) {
    if !matches!(reason, ExitReason::SupervisorDropped) {
        declare_supervise_fail(slot, bridge, generation, reason.clone());
    }
    let Some(old) = active else {
        exit_guard.finish(reason);
        return;
    };
    let deadline = tokio::time::Instant::now() + swap_grace;
    let detached = old.detach(deadline, swap_grace).await;
    exit_guard.finish(reason);
    if detached {
        drop(old.reclaim(deadline, swap_grace).await);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use concord_common::SockOpts;
    use concord_tsnet::{Event, Host};
    use tokio::sync::oneshot;

    use super::*;
    use crate::slot::{ApplyResult, DirReceipts, GenerationEnv, StartRequest};
    use crate::tailnet::Tailnet;
    use crate::testing::{login_ready, test_env};

    #[derive(Default)]
    pub(in super::super) struct HandoverLog {
        pub(in super::super) events: Mutex<Vec<&'static str>>,
        pub(in super::super) opens: AtomicUsize,
        pub(in super::super) closes: AtomicUsize,
        pub(in super::super) in_visit: AtomicBool,
        pub(in super::super) inline_calls: AtomicUsize,
        pub(in super::super) rx_dropped: AtomicBool,
        on_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        pause_once: AtomicBool,
        pause_inline_once: AtomicBool,
        release_visit: (Mutex<bool>, std::sync::Condvar),
    }

    impl HandoverLog {
        pub(in super::super) fn arm_pause(&self) {
            *lock(&self.release_visit.0) = false;
            self.pause_once.store(true, Ordering::SeqCst);
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(in super::super) fn arm_inline_pause(&self) {
            *lock(&self.release_visit.0) = false;
            self.pause_inline_once.store(true, Ordering::SeqCst);
        }

        pub(in super::super) fn release(&self) {
            *lock(&self.release_visit.0) = true;
            self.release_visit.1.notify_all();
        }
    }

    pub(in super::super) struct ReleaseOnDrop(pub(in super::super) Arc<HandoverLog>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    struct ControlledRx {
        wake: Arc<Notify>,
        log: Arc<HandoverLog>,
    }

    impl DirectRx for ControlledRx {
        fn open(&mut self) {
            self.log.opens.fetch_add(1, Ordering::SeqCst);
            lock(&self.log.events).push("open");
            let hook = lock(&self.log.on_open).take();
            if let Some(hook) = hook {
                hook();
            }
        }

        fn close(&mut self) {
            assert!(
                !self.log.in_visit.load(Ordering::SeqCst),
                "ring closed while an earlier visit was still active"
            );
            self.log.closes.fetch_add(1, Ordering::SeqCst);
            lock(&self.log.events).push("close");
        }

        fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
            if self.log.pause_once.swap(false, Ordering::SeqCst) {
                self.log.in_visit.store(true, Ordering::SeqCst);
                lock(&self.log.events).push("visit_enter");
                visit(&[]);
                tokio::task::block_in_place(|| {
                    let mut released = lock(&self.log.release_visit.0);
                    while !*released {
                        released = self
                            .log
                            .release_visit
                            .1
                            .wait(released)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                });
                lock(&self.log.events).push("visit_exit");
                self.log.in_visit.store(false, Ordering::SeqCst);
            }
        }

        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            self.log.inline_calls.fetch_add(1, Ordering::SeqCst);
            if self.log.pause_inline_once.swap(false, Ordering::SeqCst) {
                self.log.in_visit.store(true, Ordering::SeqCst);
                lock(&self.log.events).push("inline_enter");
                let mut released = lock(&self.log.release_visit.0);
                while !*released {
                    released = self
                        .log
                        .release_visit
                        .1
                        .wait(released)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                lock(&self.log.events).push("inline_exit");
                self.log.in_visit.store(false, Ordering::SeqCst);
            }
            false
        }

        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    impl Drop for ControlledRx {
        fn drop(&mut self) {
            self.log.rx_dropped.store(true, Ordering::SeqCst);
        }
    }

    pub(in super::super) type SendHook = Box<dyn Fn(&[u8]) + Send + Sync>;
    pub(in super::super) type DnsHook = Box<dyn Fn(u64, &[u8]) -> bool + Send + Sync>;
    pub(in super::super) type ControlHook = Box<dyn Fn(u64, &str) -> bool + Send + Sync>;

    #[derive(Default)]
    pub(in super::super) struct MockState {
        pub(in super::super) link_changes: AtomicUsize,
        pub(in super::super) dropped: AtomicBool,
        pub(in super::super) drop_count: AtomicUsize,
        pub(in super::super) handover: Arc<HandoverLog>,
        pub(in super::super) block_send: AtomicBool,
        pub(in super::super) no_rx: AtomicBool,
        pub(in super::super) on_send: Mutex<Option<SendHook>>,
        pub(in super::super) on_dns: Mutex<Option<DnsHook>>,
        pub(in super::super) on_control: Mutex<Option<ControlHook>>,
        pub(in super::super) on_peerapi:
            Mutex<Option<tokio::sync::mpsc::UnboundedSender<(i64, SocketAddr, SocketAddr)>>>,
    }

    pub(in super::super) struct MockNode {
        pub(in super::super) state: Arc<MockState>,
        pub(in super::super) rx_taken: bool,
    }

    impl NodeOps for MockNode {
        fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
            if self.state.block_send.load(Ordering::SeqCst) {
                return 0;
            }
            let mut n = 0;
            for (pkt, _) in packets {
                if let Some(cb) = lock(&self.state.on_send).as_ref() {
                    cb(pkt);
                }
                n += 1;
            }
            n
        }

        fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
            if self.rx_taken || self.state.no_rx.load(Ordering::SeqCst) {
                return None;
            }
            self.rx_taken = true;
            Some(Box::new(ControlledRx {
                wake,
                log: self.state.handover.clone(),
            }))
        }

        fn query_dns(&self, id: u64, query: &[u8]) -> bool {
            lock(&self.state.on_dns)
                .as_ref()
                .is_some_and(|reply| reply(id, query))
        }

        fn control(&self, id: u64, request: &str) -> bool {
            lock(&self.state.on_control)
                .as_ref()
                .is_some_and(|cb| cb(id, request))
        }

        fn serve_peerapi(&self, conn: i64, remote: SocketAddr, local: SocketAddr) -> bool {
            lock(&self.state.on_peerapi)
                .as_ref()
                .is_some_and(|tx| tx.send((conn, remote, local)).is_ok())
        }

        fn link_changed(&self) {
            self.state.link_changes.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Drop for MockNode {
        fn drop(&mut self) {
            self.state.dropped.store(true, Ordering::SeqCst);
            self.state.drop_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct MockHarness {
        slot: TailnetSlot,
        attempt: Attempt,
        launch: Arc<Launch>,
        state: Arc<MockState>,
        bridge: Arc<Bridge>,
    }

    fn mock_harness(tasks: &Tasks, swap_grace: Duration, state: Arc<MockState>) -> MockHarness {
        let (start, slot, attempt, node_tasks) = crate::tunnel::tests::test_start_fixture(
            "ts",
            PathBuf::from("/tmp/launch-mock"),
            tasks,
        );
        let generation = attempt.generation;
        let (launch, bridge) = Launch::spawn_with_grace(start, &node_tasks, swap_grace, |_| {
            Ok(ManagedNode::Mock(MockNode {
                state: state.clone(),
                rx_taken: false,
            }))
        })
        .unwrap();
        assert!(matches!(
            slot.apply(SlotEvent::RegisterLaunch {
                id: 1,
                generation,
                launch: launch.clone(),
            }),
            ApplyResult::Applied
        ));
        MockHarness {
            slot,
            attempt,
            launch,
            state,
            bridge,
        }
    }

    fn mock_launch(tasks: &Tasks) -> MockHarness {
        mock_harness(tasks, SWAP_GRACE, Arc::new(MockState::default()))
    }

    async fn wait_until(mut check: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !check() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition did not become true"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    const WAIT: Duration = Duration::from_millis(20);
    const SWAP_WAIT: Duration = Duration::from_secs(2);

    async fn wait_tunnel(slot: &TailnetSlot, wait: Duration) -> io::Result<Arc<Tunnel>> {
        match slot.tunnel_for_gen(slot.view().generation, wait).await {
            Ok(t) => Ok(t),
            Err(crate::slot::TunnelGenErr::Io(err)) => Err(err),
            Err(crate::slot::TunnelGenErr::GenChanged) => {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
    }

    fn failed(tunnel: io::Result<Arc<Tunnel>>) -> io::Error {
        match tunnel {
            Ok(_) => panic!("the node came up"),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn a_dial_that_gives_up_reports_the_nodes_last_complaint_until_it_runs() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Error("invalid key"));
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            err.to_string(),
            "tailscale node is not running yet: invalid key"
        );
        // Clearing complaint via Addrs while no stack is wired yet still reports bare timeout
        // if called before stack opens; verify complaint cleared on bridge.
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        assert_eq!(h.launch.last_complaint(), None);
        let _ = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
    }

    #[tokio::test]
    async fn a_dial_reports_why_the_node_failed() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Failed("state dir is a file"));
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert_eq!(err.to_string(), "state dir is a file");
        wait_until(|| !h.slot.is_running()).await;
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn a_link_change_before_running_reaches_the_node() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 1);

        h.bridge
            .event(Event::Login(&login_ready("https://login.test/a")));
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 2);

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let _tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 3);

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn other_addresses_replace_the_stack_and_keep_the_node() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        assert!(h.slot.is_running());
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        wait_until(|| !first.usable()).await;
        let second = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second.usable());
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert!(h.slot.is_running());
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        let same = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(Arc::ptr_eq(&second, &same));

        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 1);
        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn needs_login_tears_down_the_stack_keeps_the_node_and_recovers() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.bridge
            .event(Event::Login(&login_ready("https://login.test/reauth")));
        assert!(h.slot.is_running());
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/reauth"));
        wait_until(|| !first.usable()).await;
        assert!(!h.state.dropped.load(Ordering::SeqCst));
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 1);

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let same_ip = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &same_ip));
        assert!(same_ip.usable());
        assert_eq!(same_ip.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.bridge
            .event(Event::Login(&login_ready("https://login.test/reauth2")));
        wait_until(|| !same_ip.usable()).await;
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.4"}"#));
        let recovered = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&same_ip, &recovered));
        assert!(recovered.usable());
        assert_eq!(recovered.addrs(), &[IpAddr::from([100, 64, 0, 4])]);
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn failed_phase_tears_down_the_stack_and_closes_the_node() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.bridge.event(Event::Failed("control rejected node"));
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.to_string(), "control rejected node");
        wait_until(|| !h.slot.is_running()).await;
        wait_until(|| !first.usable()).await;
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stack_teardown_aborts_stuck_tasks_after_swap_grace() {
        struct DropSignal(Option<oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let (aborted_tx, aborted_rx) = oneshot::channel();
        let guard = DropSignal(Some(aborted_tx));
        let stuck = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });

        let (_rx_tx, rx_rx) = oneshot::channel();
        let started = tokio::time::Instant::now();
        let returned = await_teardown(
            "ts",
            stuck,
            std::future::ready(false),
            rx_rx,
            started + SWAP_GRACE,
            SWAP_GRACE,
        )
        .await;
        assert!(returned.is_none());
        assert!(started.elapsed() >= SWAP_GRACE);
        assert!(
            aborted_rx.await.is_ok(),
            "stuck task was aborted and dropped"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn await_teardown_send_timeout_or_panic_fails_handover_and_drops_rx_f265() {
        struct DropTrackRx {
            wake: Arc<Notify>,
            dropped: Arc<AtomicBool>,
        }
        impl DirectRx for DropTrackRx {
            fn open(&mut self) {}
            fn close(&mut self) {}
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
        }
        impl Drop for DropTrackRx {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }
        struct DropSignal(Option<oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        // Subcase A: driver stops cleanly and returns Some(rx), while send alone times out.
        let (aborted_tx, aborted_rx) = oneshot::channel();
        let guard = DropSignal(Some(aborted_tx));
        let stuck_send = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        let rx_dropped = Arc::new(AtomicBool::new(false));
        let (rx_tx, rx_rx) = oneshot::channel();
        let _ = rx_tx.send(Some(Box::new(DropTrackRx {
            wake: Arc::new(Notify::new()),
            dropped: rx_dropped.clone(),
        }) as Box<dyn DirectRx>));
        let started = tokio::time::Instant::now();
        let returned = await_teardown(
            "ts",
            stuck_send,
            std::future::ready(true),
            rx_rx,
            started + SWAP_GRACE,
            SWAP_GRACE,
        )
        .await;
        assert!(
            returned.is_none(),
            "send timeout must fail handover even when driver stopped and rx returned Some"
        );
        assert!(rx_dropped.load(Ordering::SeqCst));
        assert!(started.elapsed() >= SWAP_GRACE);
        assert!(aborted_rx.await.is_ok(), "stuck send task must be aborted");

        // Subcase B: driver stops cleanly and returns Some(rx), while send panics (JoinError).
        let panicking_send = tokio::spawn(async {
            panic!("simulated send task panic");
        });
        let rx_dropped_b = Arc::new(AtomicBool::new(false));
        let (rx_tx_b, rx_rx_b) = oneshot::channel();
        let _ = rx_tx_b.send(Some(Box::new(DropTrackRx {
            wake: Arc::new(Notify::new()),
            dropped: rx_dropped_b.clone(),
        }) as Box<dyn DirectRx>));
        let returned_b = await_teardown(
            "ts",
            panicking_send,
            std::future::ready(true),
            rx_rx_b,
            tokio::time::Instant::now() + SWAP_GRACE,
            SWAP_GRACE,
        )
        .await;
        assert!(
            returned_b.is_none(),
            "send JoinError must fail handover and drop returned rx"
        );
        assert!(rx_dropped_b.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stack_swap_waits_for_in_flight_visit_before_opening_new_stack() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 1);

        h.state.handover.arm_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        h.bridge.readable();
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            h.state.handover.opens.load(Ordering::SeqCst),
            1,
            "new stack must not open the ring while old visit is paused"
        );
        assert_eq!(
            h.state.handover.closes.load(Ordering::SeqCst),
            0,
            "old ring must not close before in-flight visit returns"
        );
        assert!(
            wait_tunnel(&h.slot, WAIT).await.is_err(),
            "replacement tunnel must not become ready before old driver exits"
        );

        h.state.handover.release();
        let second = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 1);
        assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 2);
        assert_eq!(
            *lock(&h.state.handover.events),
            ["open", "visit_enter", "visit_exit", "close", "open"]
        );

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn needs_login_teardown_waits_for_in_flight_visit_before_recovery() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.state.handover.arm_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        h.bridge.readable();
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge
            .event(Event::Login(&login_ready("https://login.test/reauth")));
        wait_until(|| !first.usable()).await;
        let login_err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(login_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            h.state.handover.closes.load(Ordering::SeqCst),
            0,
            "ring must not close while in-flight visit is paused during NeedsLogin teardown"
        );

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.4"}"#));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            h.state.handover.opens.load(Ordering::SeqCst),
            1,
            "recovered stack must wait for paused visit to finish"
        );

        h.state.handover.release();
        let recovered = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(recovered.addrs(), &[IpAddr::from([100, 64, 0, 4])]);
        assert_eq!(
            *lock(&h.state.handover.events),
            ["open", "visit_enter", "visit_exit", "close", "open"]
        );

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn needs_login_handover_loss_terminates_launch_immediately() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_harness(
            &tracked.tasks,
            Duration::from_millis(25),
            Arc::new(MockState::default()),
        );
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.state.handover.arm_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        h.bridge.readable();
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge
            .event(Event::Login(&login_ready("https://login.test/reauth")));
        wait_until(|| !first.usable()).await;
        wait_until(|| !h.slot.is_running()).await;
        assert!(
            h.slot
                .failed_reason()
                .as_deref()
                .is_some_and(|why| why.contains("handover"))
        );
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
        h.state.handover.release();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn address_swap_handover_loss_terminates_launch() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_harness(
            &tracked.tasks,
            Duration::from_millis(25),
            Arc::new(MockState::default()),
        );
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);

        h.state.handover.arm_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        h.bridge.readable();
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        wait_until(|| !h.slot.is_running()).await;
        let err = wait_tunnel(&h.slot, Duration::from_millis(200))
            .await
            .err()
            .expect("handover loss must fail subsequent tunnel requests");
        assert!(
            err.to_string().contains("handover"),
            "unexpected handover loss error: {err}"
        );
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
        h.state.handover.release();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn driver_exit_while_send_blocked_on_backpressure_fails_slot_and_drops_node() {
        // Part 1: Direct `Tunnel::wire` (without `supervise` cancelling `tunnel.stop`) verifies
        // `send()` itself observes real `writable.notified()` `Poll::Pending` AND wakes directly
        // via `driver_exited.cancelled()` returning `BrokenPipe`.
        {
            let tracked = crate::testing::Tracked::new();
            let state = Arc::new(MockState::default());
            state.block_send.store(true, Ordering::SeqCst);
            let slot = TailnetSlot::for_test(
                Tailnet::ephemeral(),
                PathBuf::from("/tmp/launch-bp-direct"),
                DirReceipts::default(),
                tracked.tasks.clone(),
            );
            let gen_env = GenerationEnv::new(test_env(), SockOpts::default());
            let (mut attempt, node_tasks) = Attempt::new_for_unit(1, &tracked.tasks);
            attempt.generation = 1;
            let exit = AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone());
            let (bridge, _desired) = Bridge::new(
                Start {
                    name: "ts".into(),
                    config: String::new(),
                    gen_env,
                    slot,
                    attempt,
                    exit: Arc::new(Mutex::new(Some(exit))),
                    platform: crate::testing::test_platform(),
                },
                &node_tasks,
            );
            let pending_hit = Arc::new(Notify::new());
            *lock(&bridge.on_writable_pending) = Some(pending_hit.clone());
            let mut node = ManagedNode::Mock(MockNode {
                state: state.clone(),
                rx_taken: false,
            });
            let rx = node.take_rx(bridge.readable_wake()).unwrap();
            let node_slot = NodeSlot::new_for_test(node);
            let stop = CancellationToken::new();
            let (tunnel, send_handle, send_done, rx_return) = Tunnel::wire(
                bridge,
                node_slot,
                rx,
                vec![IpAddr::from([100, 64, 0, 2])],
                &tracked.tasks,
                &stop,
            );

            let pending_fut = pending_hit.notified();
            tokio::pin!(pending_fut);
            pending_fut.as_mut().enable();
            let _conn = tunnel
                .stack
                .connect_tcp(
                    "100.64.0.9:80".parse().unwrap(),
                    concord_proxy::stack::Congestion::default(),
                )
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), pending_fut)
                .await
                .expect("send loop did not hit real Poll::Pending on writable.notified()");

            // Stop ONLY the driver (`stop` is NOT cancelled): `send()` MUST wake via
            // `driver_exited.cancelled()` and report `BrokenPipe`!
            tunnel.stop_driver();
            let outcome = tokio::time::timeout(Duration::from_secs(2), send_done)
                .await
                .expect("send loop hung in writable.notified() after driver exited")
                .expect("send_done oneshot dropped unexpectedly");
            assert_eq!(
                outcome.expect_err("expected BrokenPipe").kind(),
                io::ErrorKind::BrokenPipe
            );
            let _ = send_handle.await;
            let _ = rx_return.await;
        }

        // Part 2: Full `supervise` path: real `writable.notified()` Pending -> driver exit ->
        // slot fails with stack driver reason and node drops.
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(MockState::default());
        state.block_send.store(true, Ordering::SeqCst);
        let h = mock_harness(&tracked.tasks, SWAP_GRACE, state);
        let pending_hit = Arc::new(Notify::new());
        *lock(&h.bridge.on_writable_pending) = Some(pending_hit.clone());
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        let pending_fut = pending_hit.notified();
        tokio::pin!(pending_fut);
        pending_fut.as_mut().enable();
        let _conn = tunnel
            .stack
            .connect_tcp(
                "100.64.0.9:80".parse().unwrap(),
                concord_proxy::stack::Congestion::default(),
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), pending_fut)
            .await
            .expect("send loop did not hit real Poll::Pending on writable.notified()");

        tunnel.stop_driver();
        wait_until(|| !h.slot.is_running()).await;
        assert!(
            h.slot
                .failed_reason()
                .as_deref()
                .is_some_and(|why| why.contains("stack driver exited")),
            "unexpected reason: {:?}",
            h.slot.failed_reason()
        );
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parent_tasks_cancel_triggers_supervisor_drop_guard_to_fail_slot() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        let receipt = h.attempt.receipt.clone();
        assert!(h.slot.is_running());

        // Abruptly cancel the parent `Tasks` token while the idle `StackDriver` has no backlog:
        // single cancel tree must stop the driver, release `DirectRx`, empty `TaskTracker`,
        // fail the slot via `SupervisorExitGuard`, and drop the node + complete its receipt.
        tracked.token.cancel();
        crate::slot_view::wait_stopped(vec![receipt.clone()]).await;
        assert!(!h.slot.is_running());
        assert_eq!(
            h.slot.failed_reason().as_deref(),
            Some("tailscale supervisor stopped")
        );
        assert!(tunnel.driver_finished());
        assert!(h.state.handover.rx_dropped.load(Ordering::SeqCst));
        assert!(h.state.dropped.load(Ordering::SeqCst));
        assert!(receipt.is_empty());
        assert!(tracked.tracker.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_poll_parent_cancel_on_launch_fails_slot_and_drops_node() {
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(MockState::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/launch-pre-poll"),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), SockOpts::default());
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
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: crate::testing::test_platform(),
        };
        // Cancel parent `Tasks` BEFORE `Launch::spawn_with` spawns `supervise` so the future is
        // dropped before its first poll; pre-constructed `AttemptExit` must still fail
        // the slot and drop the node off-thread.
        tracked.token.cancel();
        let _launch = Launch::spawn_with(start, &node_tasks, |_| {
            Ok(ManagedNode::Mock(MockNode {
                state: state.clone(),
                rx_taken: false,
            }))
        })
        .unwrap();
        let receipt = attempt.receipt.clone();
        crate::slot_view::wait_stopped(vec![receipt.clone()]).await;
        assert!(!slot.is_running());
        assert_eq!(
            slot.failed_reason().as_deref(),
            Some("tailscale supervisor stopped")
        );
        assert!(state.dropped.load(Ordering::SeqCst));
        assert!(receipt.is_empty());
        assert!(tracked.tracker.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_loop_independent_failure_fails_slot_while_driver_alive() {
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(MockState::default());
        let h = mock_harness(&tracked.tasks, SWAP_GRACE, state);
        let (abort_tx, abort_rx) = oneshot::channel();
        *lock(&h.bridge.on_send_spawned) = Some(Box::new(move |abort| {
            let _ = abort_tx.send(abort);
        }));
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        let send_abort = tokio::time::timeout(Duration::from_secs(2), abort_rx)
            .await
            .expect("send task abort handle was not captured")
            .unwrap();

        // While `StackDriver` is alive and healthy, drop the production `send` future (closing
        // `send_done` oneshot independently of driver exit).
        assert!(!tunnel.driver_finished());
        send_abort.abort();
        wait_until(|| !h.slot.is_running()).await;
        assert_eq!(
            h.slot.failed_reason().as_deref(),
            Some("tailscale send loop exited")
        );
        tokio::time::timeout(Duration::from_secs(2), tunnel.wait_driver_exited())
            .await
            .expect("driver did not exit after send loop aborted");
        wait_until(|| h.state.handover.rx_dropped.load(Ordering::SeqCst)).await;
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn an_expired_control_request_is_not_submitted_through_an_open_node_gate() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let submitted = Arc::new(AtomicUsize::new(0));
        let seen = submitted.clone();
        *lock(&h.state.on_control) = Some(Box::new(move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            true
        }));
        let err = h
            .launch
            .admit_control(0, tokio::time::Instant::now(), |_| "{}".into())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(submitted.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_login_arriving_while_the_stack_opens_is_not_overwritten_by_that_stack() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let bridge = h.bridge.clone();
        *lock(&h.state.handover.on_open) = Some(Box::new(move || {
            bridge.event(Event::Login(&login_ready("https://login.test/open")));
        }));
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        wait_until(|| h.state.handover.closes.load(Ordering::SeqCst) == 1).await;
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/open"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn target_version_handles_aba_coalescing_needs_login_interleaving_and_stale_clear() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let (slot, generation) = h.bridge.slot();

        let desired = crate::tunnel::tests::desired_receiver(&h.bridge);
        let (pending_tx, pending_rx) = std::sync::mpsc::sync_channel(1);
        let (publish_tx, publish_rx) = std::sync::mpsc::sync_channel(1);
        slot.set_after_drain_hook(Some(Box::new(move || {
            pending_tx.send(()).unwrap();
            publish_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        })));
        let bridge = h.bridge.clone();
        let publisher = std::thread::spawn(move || {
            bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        });
        pending_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let before_publish = desired.borrow().0;
        publish_tx.send(()).unwrap();
        publisher.join().unwrap();
        assert_eq!(before_publish, 0, "target watch led the slot publication");
        assert_eq!(desired.borrow().0, 1);
        let first = wait_tunnel(slot, SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        // Part C: same-version `Cleared(v1)` arriving after `Ready(v1)` is rejected.
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            }),
            ApplyResult::Rejected
        ));
        let still_first = wait_tunnel(slot, SWAP_WAIT).await.unwrap();
        assert!(Arc::ptr_eq(&first, &still_first));

        // Part A: Deterministically pause `supervise` before it reads `desired`, emit B (v2) then
        // A (v3), then release `supervise` so `watch` MUST coalesce B -> A and reuse the EXACT
        // same `Arc<Tunnel>` while re-publishing `Ready(v3)`.
        let pause_entered = Arc::new(Notify::new());
        let pause_release = Arc::new(Notify::new());
        *lock(&h.bridge.supervise_pause) = Some((pause_entered.clone(), pause_release.clone()));
        let entered_fut = pause_entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        tokio::time::timeout(Duration::from_secs(2), entered_fut)
            .await
            .expect("supervise did not reach controlled coalescing pause");
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        pause_release.notify_one();
        let recovered = wait_tunnel(slot, SWAP_WAIT).await.unwrap();
        assert!(
            Arc::ptr_eq(&first, &recovered),
            "coalesced A -> B -> A must reuse the exact same Arc<Tunnel> at target_ver 3"
        );
        // Part B: after `NeedsLogin(v4)`, neither the stale `Ready(v3)` nor a future `Ready(v5)`
        // may land.
        h.bridge
            .event(Event::Login(&login_ready("https://login.test/v4")));
        assert_eq!(
            slot.needs_login_url().as_deref(),
            Some("https://login.test/v4")
        );
        for target_ver in [3, 5] {
            assert!(matches!(
                slot.apply(SlotEvent::Tunnel {
                    generation,
                    target_ver,
                    update: TunnelUpdate::Ready(recovered.clone()),
                }),
                ApplyResult::Rejected
            ));
        }
        let err = wait_tunnel(slot, SWAP_WAIT)
            .await
            .err()
            .expect("slot must remain NeedsLogin");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/v4"));
    }

    #[test]
    fn off_thread_drop_runs_off_caller_thread_when_blocking_pool_shut_down() {
        struct BlockedDrop {
            entered: std::sync::mpsc::Sender<std::thread::ThreadId>,
            release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl Drop for BlockedDrop {
            fn drop(&mut self) {
                let _ = self.entered.send(std::thread::current().id());
                if let Some(rx) = lock(&self.release).take() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tasks = rt.block_on(async { crate::testing::Tracked::new().tasks });
        rt.shutdown_background();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (slot, receipt) = NodeSlot::new_for_test_with_receipt(ManagedNode::Stub {
            _guard: Box::new(BlockedDrop {
                entered: entered_tx,
                release: Mutex::new(Some(release_rx)),
            }),
            sent_packets: None,
            dns: None,
        });
        let caller = std::thread::current().id();

        let ticket = slot.take_close_ticket().expect("node ticket");
        ticket.dispatch_on(&tasks);

        let drop_thread = entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("OffThreadDrop did not spawn tsnet-stop thread");
        assert_ne!(
            drop_thread, caller,
            "node drop must NEVER run synchronously on the caller thread"
        );
        assert!(!receipt.is_empty());
        let _ = release_tx.send(());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !receipt.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(receipt.is_empty(), "receipt did not complete after drop");
    }

    /// §13.7 ⑧.1 / ⑤.6a (r16 #4): when `Node` has no RX ring and never receives `Addrs` (stays
    /// `Idle` or `NeedsLogin`), `supervise` must fail immediately on initial `take_rx`, drop the
    /// node handle exactly once through the single `CloseTicket`, and unblock same-dir `admit`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ringless_node_without_addrs_fails_immediately_drops_once_and_allows_same_dir_admit_r16_4()
     {
        let tracked = crate::testing::Tracked::new();
        let receipts = DirReceipts::default();
        let dir = PathBuf::from("/tmp/r16-4-ringless");
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            dir.clone(),
            receipts.clone(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), SockOpts::default());
        let (mut attempt, node_tasks) = Attempt::new(
            1,
            Arc::from("tailscale"),
            None,
            gen_env.env.clone(),
            &tracked.tasks,
        );
        let res = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: crate::slot::StartLease::Current,
        }));
        let generation = match res {
            ApplyResult::Started { generation } => generation,
            other => panic!("expected Started, got {other:?}"),
        };
        attempt.generation = generation;
        let exit = AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone());
        let start = Start {
            name: Arc::from("tailscale"),
            config: "{}".into(),
            gen_env,
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: crate::testing::test_platform(),
        };
        let state = Arc::new(MockState::default());
        state.no_rx.store(true, Ordering::SeqCst);
        // Never emit Addrs — DesiredStack remains Idle!
        let _launch = Launch::spawn_with(start, &node_tasks, |_| {
            Ok(ManagedNode::Mock(MockNode {
                state: state.clone(),
                rx_taken: false,
            }))
        })
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while slot.failed_reason().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("ringless node under Idle must fail immediately without waiting for Addrs");
        assert!(
            slot.failed_reason()
                .as_deref()
                .is_some_and(|r| r.contains("RX ring")),
            "unexpected failure reason: {:?}",
            slot.failed_reason()
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !state.dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("ringless node must be dropped via CloseTicket");
        assert_eq!(state.drop_count.load(Ordering::SeqCst), 1);
        let admit = tokio::time::timeout(
            Duration::from_secs(2),
            receipts.admit(&dir, &CancellationToken::new()),
        )
        .await
        .expect("same-dir admit must unblock after ringless failure");
        assert_eq!(admit, crate::receipts::AdmitResult::Ready);
    }

    /// §13.7 ③.3 (r16 #4): once `supervise` chooses a failure reason, it declares `SlotEvent::Fail`
    /// BEFORE awaiting async `old.teardown(swap_grace)` so a concurrent `Halt` during stack
    /// teardown cannot steal first-declarer ownership or overwrite the failure into `Stopped`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_declares_failure_before_stack_teardown_so_halt_cannot_steal_reason_r16_4() {
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(MockState::default());
        let h = mock_harness(&tracked.tasks, Duration::from_secs(5), state.clone());
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
        let tunnel = tokio::time::timeout(
            Duration::from_secs(2),
            h.slot.tunnel_for_gen(1, Duration::from_secs(2)),
        )
        .await
        .unwrap()
        .unwrap();

        // Arm ControlledRx pause so `old.teardown(swap_grace).await` blocks inside driver visit!
        state.handover.arm_pause();
        let _release = ReleaseOnDrop(state.handover.clone());
        h.bridge.readable_wake().notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !state.handover.in_visit.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("driver did not enter paused visit");

        // Break the active stack so `supervise` exits loop with `StackExited` and enters teardown.
        tunnel.request_stop();
        // Wait until `supervise` has declared `Closing` (which cancels `attempt.stop`!) BEFORE
        // releasing `ControlledRx` — proving `Fail` was declared BEFORE `old.teardown` finished!
        tokio::time::timeout(Duration::from_secs(2), h.attempt.stop.cancelled())
            .await
            .expect(
                "supervise must declare Fail (cancelling attempt.stop) before teardown finishes",
            );
        assert!(
            state.handover.in_visit.load(Ordering::SeqCst),
            "teardown must still be blocked on ControlledRx when Fail declaration runs"
        );

        // Concurrent Halt arrives while `old.teardown` is still blocked: must NOT overwrite reason!
        let _ = h.slot.declare_teardown(crate::slot::TeardownEvent::Admin {
            target: crate::slot::ClosingTarget::Stopped,
            reason: Some(ExitReason::Halted),
        });
        state.handover.release();

        tokio::time::timeout(Duration::from_secs(2), async {
            while h.slot.is_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("slot did not finish teardown");
        assert!(
            h.slot.failed_reason().is_some(),
            "Halt during stack teardown must not overwrite supervisor failure into Stopped"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn address_swap_waits_for_in_flight_inline_readable_and_reattaches_new_stack() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);

        h.state.handover.arm_inline_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        let bridge_for_thread = h.bridge.clone();
        let handover_for_thread = h.state.handover.clone();
        let caller = std::thread::spawn(move || {
            loop {
                let before = handover_for_thread.inline_calls.load(Ordering::SeqCst);
                bridge_for_thread.readable();
                if handover_for_thread.inline_calls.load(Ordering::SeqCst) > before {
                    break;
                }
                std::thread::yield_now();
            }
        });
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        wait_until(|| !first.usable()).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            h.state.handover.closes.load(Ordering::SeqCst),
            0,
            "DirectRx::close() must wait until in-flight inline RX exits"
        );
        assert_eq!(
            h.state.handover.opens.load(Ordering::SeqCst),
            1,
            "replacement stack must not open DirectRx while inline RX is active"
        );

        h.state.handover.release();
        caller.join().unwrap();

        let second = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert_eq!(
            *lock(&h.state.handover.events),
            ["open", "inline_enter", "inline_exit", "close", "open"]
        );

        let before = h.state.handover.inline_calls.load(Ordering::SeqCst);
        let bridge_for_thread = h.bridge.clone();
        wait_until(|| {
            let bridge = bridge_for_thread.clone();
            std::thread::spawn(move || bridge.readable())
                .join()
                .unwrap();
            h.state.handover.inline_calls.load(Ordering::SeqCst) > before
        })
        .await;

        h.attempt.stop.cancel();
        tokio::time::timeout(
            SWAP_WAIT,
            crate::slot_view::wait_stopped(vec![h.attempt.receipt.clone()]),
        )
        .await
        .expect("attempt did not stop cleanly");
        let after_stop = h.state.handover.inline_calls.load(Ordering::SeqCst);
        let bridge_for_thread = h.bridge.clone();
        std::thread::spawn(move || bridge_for_thread.readable())
            .join()
            .unwrap();
        assert_eq!(
            h.state.handover.inline_calls.load(Ordering::SeqCst),
            after_stop,
            "late readable() after stop_stack() must perform zero inline RX calls"
        );

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_linux_wire_leaves_inline_rx_disabled() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let _tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        let b = h.bridge.clone();
        std::thread::spawn(move || b.readable()).join().unwrap();
        assert_eq!(h.state.handover.inline_calls.load(Ordering::SeqCst), 0);
        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    /// r17 Item 3: Real `Event::Failed` and `Halt` parent cancellation must detach `Bridge`'s
    /// inline borrow BEFORE stopping the driver or closing/returning `DirectRx`, and must still
    /// drain cleanly even while a caller retains an extra `Arc<Tunnel>`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fail_and_halt_parent_cancel_detach_before_closing_rx_even_with_held_tunnel_r17_3() {
        if !concord_proxy::stack::INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::mpsc as std_mpsc;

        for trigger_fail in [true, false] {
            let tracked = crate::testing::Tracked::new();
            let h = mock_launch(&tracked.tasks);
            let receipt = h.attempt.receipt.clone();
            h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
            let held_tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
            // Attach explicitly so this parent-cancel detach contract runs on every platform.
            h.bridge.attach_inline(held_tunnel.stack.clone());

            let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
            let (release_tx, release_rx) = std_mpsc::sync_channel(1);
            let release_rx = Arc::new(Mutex::new(release_rx));
            let paused_once = Arc::new(AtomicBool::new(false));
            h.bridge.set_before_inline(move || {
                if !paused_once.swap(true, Ordering::SeqCst) {
                    let _ = entered_tx.try_send(());
                    let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
                }
            });
            let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
            h.bridge.set_on_detach_contended(move || {
                let _ = contended_tx.try_send(());
            });

            // Pause `Bridge::readable` AFTER acquiring `Bridge.inline` and BEFORE `Stack.inner`.
            let b_cb = h.bridge.clone();
            let cb_thread = std::thread::spawn(move || b_cb.readable());
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("Bridge::readable did not borrow stack");

            if trigger_fail {
                h.bridge.event(Event::Failed("control-plane-lost"));
            } else {
                let declared = h
                    .slot
                    .declare_teardown(crate::slot::TeardownEvent::Admin {
                        target: crate::slot::ClosingTarget::Stopped,
                        reason: Some(ExitReason::Halted),
                    })
                    .expect("Halt must declare Closing");
                declared.revoke();
                let deferred = h.slot.finish_close_deferred(declared.id);
                deferred.run();
            }

            // Wait until supervisor's `request_stop` hits `Bridge.inline` lock contention.
            contended_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("teardown did not contend on Bridge.inline during active borrow");

            assert!(
                !held_tunnel.usable(),
                "parent cancel must mark held tunnel unusable immediately"
            );
            if trigger_fail {
                assert!(
                    h.slot.is_running(),
                    "the attempt (and Go stop) must not finish while Bridge::readable holds inline borrow"
                );
            }
            assert_eq!(
                h.state.handover.closes.load(Ordering::SeqCst),
                0,
                "DirectRx must NOT close while Bridge::readable still holds inline borrow"
            );
            assert!(
                !h.state.handover.rx_dropped.load(Ordering::SeqCst),
                "DirectRx must NOT be returned/dropped while Bridge::readable holds inline borrow"
            );
            assert!(
                !receipt.is_empty(),
                "attempt receipt must NOT complete before Bridge::readable releases"
            );

            // Release callback while `held_tunnel` is STILL held alive by the caller.
            release_tx.send(()).unwrap();
            cb_thread.join().unwrap();

            tokio::time::timeout(
                Duration::from_secs(2),
                crate::slot_view::wait_stopped(vec![receipt.clone()]),
            )
            .await
            .expect("attempt must drain cleanly after callback exits even with held Arc<Tunnel>");
            assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 1);
            assert!(h.state.handover.rx_dropped.load(Ordering::SeqCst));
            assert!(held_tunnel.driver_finished());
            assert!(h.state.dropped.load(Ordering::SeqCst));
            assert!(tracked.tracker.is_empty());

            drop(held_tunnel);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn f315_backlog_parent_cancel_and_swap_never_close_rx_before_inline_borrow_exits() {
        if !concord_proxy::stack::INLINE_RX_SUPPORTED {
            return;
        }
        use std::net::SocketAddr;
        use std::sync::mpsc as std_mpsc;

        use concord_proxy::stack::{Congestion, OUTBOUND_QUEUE};

        #[derive(Clone, Copy)]
        enum Trigger {
            AttemptStopFirst,
            FailAndRevoke,
            AddressSwap,
        }

        for trigger in [
            Trigger::AttemptStopFirst,
            Trigger::FailAndRevoke,
            Trigger::AddressSwap,
        ] {
            let tracked = crate::testing::Tracked::new();
            let state = Arc::new(MockState::default());
            state.block_send.store(true, Ordering::SeqCst);
            let h = mock_harness(&tracked.tasks, SWAP_GRACE, state);
            let receipt = h.attempt.receipt.clone();
            let writable_pending = Arc::new(Notify::new());
            *lock(&h.bridge.on_writable_pending) = Some(writable_pending.clone());
            let (send_abort_tx, send_abort_rx) = oneshot::channel();
            *lock(&h.bridge.on_send_spawned) = Some(Box::new(move |abort| {
                let _ = send_abort_tx.send(abort);
            }));
            let send_done_notify = Arc::new(Notify::new());
            *lock(&h.bridge.on_send_done) = Some(send_done_notify.clone());

            h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
            let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
            let send_abort = tokio::time::timeout(Duration::from_secs(2), send_abort_rx)
                .await
                .expect("send task handle not captured")
                .unwrap();
            assert!(!h.bridge.is_inline_idle());

            // Drive send into wait_writable and fill OUTBOUND_QUEUE + inner.tx.queue backlog so
            // `drive_loop` actively selects on `out.closed()`.
            let mut conns = Vec::with_capacity(OUTBOUND_QUEUE + 64);
            for idx in 0..(OUTBOUND_QUEUE + 64) {
                let port = 10000 + (idx % 50000) as u16;
                let dst = SocketAddr::from(([100, 64, 0, 9], port));
                conns.push(first.stack.connect_tcp(dst, Congestion::Cubic).unwrap());
            }
            tokio::time::timeout(Duration::from_secs(2), writable_pending.notified())
                .await
                .expect("send task did not reach wait_writable under TX backlog");

            let (entered_tx, entered_rx) = oneshot::channel();
            let entered_tx = Mutex::new(Some(entered_tx));
            let (release_tx, release_rx) = std_mpsc::sync_channel(1);
            let release_rx = Arc::new(Mutex::new(release_rx));
            let paused_once = Arc::new(AtomicBool::new(false));
            h.bridge.set_before_inline(move || {
                if !paused_once.swap(true, Ordering::SeqCst) {
                    if let Some(tx) = lock(&entered_tx).take() {
                        let _ = tx.send(());
                    }
                    let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
                }
            });
            let (contended_tx, contended_rx) = oneshot::channel();
            let contended_tx = Mutex::new(Some(contended_tx));
            h.bridge.set_on_detach_contended(move || {
                if let Some(tx) = lock(&contended_tx).take() {
                    let _ = tx.send(());
                }
            });

            let b_cb = h.bridge.clone();
            let cb_thread = std::thread::spawn(move || b_cb.readable());
            tokio::time::timeout(Duration::from_secs(2), entered_rx)
                .await
                .expect("Bridge::readable did not acquire InlineBorrowGuard")
                .unwrap();
            assert_eq!(h.bridge.inline_in_flight(), 1);

            match trigger {
                Trigger::AttemptStopFirst => {
                    h.attempt.stop.cancel();
                }
                Trigger::FailAndRevoke => {
                    h.attempt.revoke();
                    h.bridge.event(Event::Failed("backlog-fail"));
                    // Wake `send` out of `wait_writable` so it observes `NodeSlot::Revoked`
                    // (`Err(BrokenPipe)`) and MUST still retain `StackRecv` until `send_stop`.
                    h.bridge.writable();
                }
                Trigger::AddressSwap => {
                    h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
                }
            }

            tokio::time::timeout(Duration::from_secs(2), contended_rx)
                .await
                .expect("teardown did not contend on InlineGate during active borrow")
                .unwrap();
            if matches!(trigger, Trigger::FailAndRevoke) {
                tokio::time::timeout(Duration::from_secs(2), send_done_notify.notified())
                    .await
                    .expect("send task did not observe NodeSlot::Revoked and emit done");
            }
            if matches!(trigger, Trigger::AttemptStopFirst) {
                // A task the cancelled attempt had stopped would never wait here again.
                *lock(&h.bridge.on_writable_pending) = Some(writable_pending.clone());
                h.bridge.writable();
                tokio::time::timeout(Duration::from_secs(2), writable_pending.notified())
                    .await
                    .expect("send task must still run after its attempt was cancelled");
            }
            // Deterministic single-thread scheduler turns: poke driver and yield until all ready
            // tasks (`send`, `drive_loop`, `supervise`) have polled without any fixed-ms sleep.
            h.bridge.readable_wake().notify_one();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(!first.usable());
            assert!(
                !first.send_stop_is_cancelled(),
                "send_stop must NOT cancel before Bridge inline borrow exits"
            );
            assert!(
                !send_abort.is_finished(),
                "send task must stay alive holding StackRecv while Bridge::readable holds borrow"
            );
            assert_eq!(
                h.state.handover.closes.load(Ordering::SeqCst),
                0,
                "DirectRx must NOT close via out.closed() while Bridge::readable holds borrow"
            );
            assert!(!h.state.handover.rx_dropped.load(Ordering::SeqCst));
            assert!(!first.driver_finished());
            assert_eq!(h.bridge.inline_in_flight(), 1);

            release_tx.send(()).unwrap();
            cb_thread.join().unwrap();
            drop(conns);

            match trigger {
                Trigger::AttemptStopFirst | Trigger::FailAndRevoke => {
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        crate::slot_view::wait_stopped(vec![receipt]),
                    )
                    .await
                    .expect("attempt must drain cleanly once callback exits");
                    assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 1);
                    assert!(h.state.handover.rx_dropped.load(Ordering::SeqCst));
                    assert!(first.driver_finished());
                    assert!(tracked.tracker.is_empty());
                }
                Trigger::AddressSwap => {
                    let second = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
                    assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
                    assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 1);
                    assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 2);
                    h.attempt.stop.cancel();
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        crate::slot_view::wait_stopped(vec![receipt]),
                    )
                    .await
                    .expect("swapped attempt must drain on stop");
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f265_f239_detach_timeout_reports_failure_defers_cleanup_and_blocks_readmission_until_borrow_exits()
     {
        if !concord_proxy::stack::INLINE_RX_SUPPORTED {
            return;
        }
        use std::sync::mpsc as std_mpsc;

        for swap_trigger in [true, false] {
            let tracked = crate::testing::Tracked::new();
            let (parks_tx, mut parks) = tokio::sync::watch::channel(0u64);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .on_thread_park(move || parks_tx.send_modify(|n| *n += 1))
                .build()
                .unwrap();
            let tasks = Tasks::new(
                tracked.tracker.clone(),
                tracked.token.clone(),
                runtime.handle().clone(),
            );
            let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
            let runtime_thread = std::thread::spawn(move || {
                runtime.block_on(async {
                    let _ = quit_rx.await;
                })
            });
            let grace = Duration::from_millis(60);
            let h = mock_harness(&tasks, grace, Arc::new(MockState::default()));
            let receipt = h.attempt.receipt.clone();
            h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
            let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
            assert!(!h.bridge.is_inline_idle());

            let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
            let (release_tx, release_rx) = std_mpsc::sync_channel(1);
            let release_rx = Arc::new(Mutex::new(release_rx));
            let paused_once = Arc::new(AtomicBool::new(false));
            h.bridge.set_before_inline(move || {
                if !paused_once.swap(true, Ordering::SeqCst) {
                    let _ = entered_tx.try_send(());
                    let _ = lock(&release_rx).recv();
                }
            });
            let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
            h.bridge.set_on_detach_contended(move || {
                let _ = contended_tx.try_send(());
            });
            let (timed_out_tx, timed_out_rx) = std_mpsc::sync_channel(1);
            let parks_seen = parks.clone();
            h.bridge.set_on_detach_timed_out(move || {
                let _ = timed_out_tx.try_send(*parks_seen.borrow());
            });

            let b_cb = h.bridge.clone();
            let cb_thread = std::thread::spawn(move || b_cb.readable());
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("Bridge::readable did not borrow stack");

            let started = tokio::time::Instant::now();
            if swap_trigger {
                h.bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
            } else {
                h.bridge.event(Event::Failed("exit-with-stuck-borrow"));
            }
            contended_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("teardown did not contend on InlineGate");

            // Failure must be reported promptly at the shared deadline (not blocked for 5 s).
            tokio::time::timeout(Duration::from_secs(1), async {
                let mut rx = h.slot.watch();
                while h.slot.failed_reason().is_none() {
                    let _ = rx.changed().await;
                }
            })
            .await
            .expect("detach timeout must report failure within bounded grace");
            let parks_at_timeout = timed_out_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("teardown must wait for the stuck borrow until the shared deadline");
            assert!(started.elapsed() < Duration::from_secs(1));

            // While callback is STILL stuck after timeout:
            // - DirectRx is NOT closed and NOT returned/dropped;
            // - re-attachment on this Bridge is refused;
            // - late readable() performs zero inline calls;
            // - LifecycleReceipt::drained() stays blocked (Option A tradeoff: no premature same-dir restart).
            assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 0);
            assert!(!h.state.handover.rx_dropped.load(Ordering::SeqCst));
            assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 1);
            assert!(!h.bridge.attach_inline(first.stack.clone()));
            let calls_before = h.state.handover.inline_calls.load(Ordering::SeqCst);
            let b_late = h.bridge.clone();
            let late = std::thread::spawn(move || b_late.readable());
            wait_until(|| late.is_finished()).await;
            late.join().unwrap();
            assert_eq!(
                h.state.handover.inline_calls.load(Ordering::SeqCst),
                calls_before
            );
            // The runtime parks only with no task ready, so a park after the timeout means the
            // detach task, spawned before it, has run until it waits on the borrow.
            tokio::time::timeout(
                Duration::from_secs(2),
                parks.wait_for(|n| *n > parks_at_timeout),
            )
            .await
            .expect("node runtime must go idle after the detach timeout")
            .unwrap();
            assert!(!first.send_stop_is_cancelled());
            assert!(!first.driver_finished());
            assert!(
                !receipt.is_empty(),
                "receipt.drained() must stay pending while lingering borrow keeps send/drive alive"
            );

            // Release the stuck callback AFTER timeout: the deferred stop fires off-lock, closes and
            // drops DirectRx (never returned to a replacement stack), and drains the tracker.
            release_tx.send(()).unwrap();
            wait_until(|| cb_thread.is_finished()).await;
            cb_thread.join().unwrap();

            tokio::time::timeout(
                Duration::from_secs(2),
                crate::slot_view::wait_stopped(vec![receipt]),
            )
            .await
            .expect("attempt must drain cleanly once lingering callback exits");
            assert!(h.bridge.is_inline_idle());
            assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 1);
            assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 1);
            assert!(h.state.handover.rx_dropped.load(Ordering::SeqCst));
            assert!(first.driver_finished());
            assert!(h.state.dropped.load(Ordering::SeqCst));
            assert!(tracked.tracker.is_empty());
            drop((first, h));
            quit_tx.send(()).unwrap();
            wait_until(|| runtime_thread.is_finished()).await;
            runtime_thread.join().unwrap();
        }
    }
}
