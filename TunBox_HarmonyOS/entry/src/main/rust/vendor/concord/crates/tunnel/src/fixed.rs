//! Flows admitted for this device's own loopback, such as a tailnet peer reaching a listed
//! port. Their destination is decided before they get here: they show as DIRECT and are dialed
//! from a socket of the device's own, past everything that could read them as going elsewhere.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::task::until_cancelled;
use concord_common::{
    Address, BoxStream, ConnRecord, ConnStep, FlowMeta, PacketBuf, SockOpts, Special, UdpAssoc,
    UdpFlow, UdpPayload, UdpReply,
};
use concord_group::Touch;
use concord_net::relay;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::coop::consume_budget;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::future::FutureExt as _;
use tokio_util::sync::CancellationToken;

use crate::flow::FlowState;
use crate::route::{Decision, route};
use crate::runtime::{Inner, Runtime};
use crate::table::{Registration, Tracked};
use crate::tcp::{DIAL_TIMEOUT, TrackedMeter, end_of, failed_record, new_record, server_host};

#[cfg(test)]
mod tests;

use crate::udp::{PENDING_CAPACITY, idle_for};

struct Admitted {
    runtime: Arc<Runtime>,
    flow: FlowState,
    decision: Decision,
    target: SocketAddr,
}

async fn admit(inner: &Inner, mut meta: FlowMeta) -> Option<Admitted> {
    let runtime = inner.runtime_for(meta.inbound.kind)?;
    let Address::Socket(target) = meta.dst else {
        return None;
    };
    meta.inbound.special = Some(Arc::new(Special {
        proxy: Some(Arc::from("DIRECT")),
        rules: None,
    }));
    let mut flow = FlowState::new(meta);
    let live = runtime.live();
    let decision = route(&mut flow, &runtime, &live, Touch::Yes).await.ok()?;
    tracing::info!("{}", decision.match_text(&flow, &live));
    flow.dst_ip = Some(target.ip());
    flow.timing.mark(ConnStep::DialStart);
    Some(Admitted {
        runtime,
        flow,
        decision,
        target,
    })
}

fn register(
    inner: &Inner,
    admitted: &Admitted,
    scope: &CancellationToken,
    closes: u64,
) -> Option<Registration> {
    admitted.flow.timing.mark(ConnStep::DialEnd);
    let destination = server_host(&admitted.decision.leaf.info().addr);
    let mut record: Arc<ConnRecord> =
        new_record(&admitted.flow, &admitted.decision, destination, None);
    Arc::get_mut(&mut record)
        .expect("a new record has one owner")
        .cancel = scope.child_token();
    inner.table.register_since(record, closes)
}

fn dial_failed(inner: &Inner, admitted: &Admitted, error: &io::Error) {
    tracing::warn!(
        "[{}] dial DIRECT {} --> {} error: {error}",
        admitted.flow.network_name(),
        admitted.flow.source_detail(),
        admitted.target
    );
    inner
        .table
        .failed(|| failed_record(&admitted.flow, &admitted.decision, error));
}

pub(crate) async fn tcp(
    inner: Arc<Inner>,
    meta: FlowMeta,
    stream: BoxStream,
    scope: CancellationToken,
) {
    let closing = inner.table.closing();
    let closes = inner.table.closes();
    let set_up = async {
        let admitted = admit(&inner, meta).await?;
        let env = admitted.runtime.outbounds.env();
        let opts = SockOpts::default();
        let dial = timeout(
            DIAL_TIMEOUT,
            env.sockets.connect_stream(admitted.target, &opts),
        );
        let remote = dial
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        match remote {
            Ok(remote) => Some((remote, register(&inner, &admitted, &scope, closes)?)),
            Err(error) => {
                dial_failed(&inner, &admitted, &error);
                None
            }
        }
    };
    let Some(Some(Some((remote, registration)))) =
        until_cancelled(&scope, set_up.with_cancellation_token(&closing)).await
    else {
        return;
    };
    let tracked = registration.tracked();
    let cancel = tracked.record.cancel.clone();
    let outcome = relay(stream, remote, &TrackedMeter(tracked), &cancel).await;
    tracked.record.set_end(end_of(&outcome));
}

/// A peer and the loopback address its datagrams go to.
type Key = (SocketAddr, SocketAddr);
type Flows = Arc<Mutex<HashMap<Key, mpsc::Sender<PacketBuf>>>>;

/// The flows of one admitted port. They are this association's alone, so closing it ends
/// exactly them, and a later association of the same port shares nothing with it.
struct Assoc {
    inner: Arc<Inner>,
    scope: CancellationToken,
    flows: Flows,
}

pub(crate) fn open_udp(inner: &Arc<Inner>) -> Arc<dyn UdpAssoc> {
    Arc::new(Assoc {
        inner: inner.clone(),
        scope: CancellationToken::new(),
        flows: Flows::default(),
    })
}

impl UdpAssoc for Assoc {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let Address::Socket(target) = flow.dst else {
            return;
        };
        if self.scope.is_cancelled() || !self.inner.handles(flow.inbound.kind) {
            return;
        }
        let key = (flow.src, target);
        let mut packet = payload.into_packet();
        let mut flows = lock(&self.flows);
        if let Some(open) = flows.get(&key) {
            match open.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(back)) => packet = back,
            }
        }
        if flows.len() >= self.inner.nat.max_flows && !flows.contains_key(&key) {
            return;
        }
        let idle = idle_for(target.port(), packet.as_slice());
        let (queue, queued) = mpsc::channel(PENDING_CAPACITY);
        let _ = queue.try_send(packet);
        flows.insert(key, queue.clone());
        drop(flows);
        let task = UdpTask {
            inner: self.inner.clone(),
            scope: self.scope.clone(),
            closes: self.inner.table.closes(),
            closing: self.inner.table.closing(),
            meta: flow.meta(),
            reply: reply.clone(),
            idle,
            _listed: Listed {
                flows: self.flows.clone(),
                key,
                queue,
            },
        };
        self.inner.tasks.spawn_to_end(task.run(queued));
    }

    fn close(&self) {
        self.scope.cancel();
    }
}

impl Drop for Assoc {
    fn drop(&mut self) {
        self.scope.cancel();
    }
}

/// Takes a flow's queue out of the map when its task ends, unless a later task replaced it.
struct Listed {
    flows: Flows,
    key: Key,
    queue: mpsc::Sender<PacketBuf>,
}

impl Drop for Listed {
    fn drop(&mut self) {
        let mut flows = lock(&self.flows);
        if flows
            .get(&self.key)
            .is_some_and(|open| open.same_channel(&self.queue))
        {
            flows.remove(&self.key);
        }
    }
}

struct UdpTask {
    inner: Arc<Inner>,
    scope: CancellationToken,
    closes: u64,
    closing: CancellationToken,
    meta: FlowMeta,
    reply: Arc<dyn UdpReply>,
    idle: Duration,
    _listed: Listed,
}

impl UdpTask {
    async fn run(self, mut queued: mpsc::Receiver<PacketBuf>) {
        let set_up = async {
            let admitted = admit(&self.inner, self.meta.clone()).await?;
            match connect_udp(&admitted).await {
                Ok(socket) => {
                    let registration = register(&self.inner, &admitted, &self.scope, self.closes)?;
                    Some((admitted, socket, registration))
                }
                Err(error) => {
                    dial_failed(&self.inner, &admitted, &error);
                    None
                }
            }
        };
        let Some(Some(Some((admitted, socket, registration)))) =
            until_cancelled(&self.scope, set_up.with_cancellation_token(&self.closing)).await
        else {
            return;
        };
        let tracked = registration.tracked();
        let cancel = tracked.record.cancel.clone();
        let target = admitted.target;
        drop(admitted);
        let exchange = exchange(
            &socket,
            &mut queued,
            &*self.reply,
            tracked,
            target,
            self.idle,
        );
        let _ = until_cancelled(&cancel, exchange).await;
    }
}

/// Connected, so the kernel hands over only what the target itself answers.
async fn connect_udp(admitted: &Admitted) -> io::Result<UdpSocket> {
    let env = admitted.runtime.outbounds.env();
    let socket = env
        .sockets
        .bind_udp(admitted.target.ip(), &SockOpts::default())?;
    socket.connect(admitted.target).await?;
    Ok(socket)
}

async fn exchange(
    socket: &UdpSocket,
    queued: &mut mpsc::Receiver<PacketBuf>,
    reply: &dyn UdpReply,
    tracked: &Arc<Tracked>,
    target: SocketAddr,
    idle: Duration,
) {
    let from = Address::Socket(target);
    let mut deadline = Instant::now() + idle;
    loop {
        tokio::select! {
            packet = queued.recv() => {
                let Some(packet) = packet else { return };
                // A refused datagram is lost like any other; the service may come up later.
                if let Ok(sent) = socket.send(packet.as_slice()).await {
                    tracked.uploaded(sent as u64);
                }
            }
            readable = socket.readable() => {
                if readable.is_err() {
                    return;
                }
                consume_budget().await;
                let mut packet = PacketBuf::take();
                let Ok(len) = socket.try_recv(packet.spare_mut()) else {
                    continue;
                };
                packet.advance(len);
                match reply.write_back(packet.as_slice(), &from).await {
                    Ok(()) => tracked.downloaded(len as u64),
                    Err(error) if error.kind() == io::ErrorKind::NotConnected => return,
                    Err(_) => {}
                }
            }
            () = sleep_until(deadline) => return,
        }
        deadline = Instant::now() + idle;
    }
}
