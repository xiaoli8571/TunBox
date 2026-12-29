use std::pin::pin;

use concord_common::PacketSessionExt as _;
use concord_net::LoopbackGuard;
use dashmap::mapref::entry::Entry;

use super::recv::start_receiving;
use super::*;
use crate::runtime::LiveOptions;
use crate::smart::Before;
use crate::target::Via;

pub(super) struct SessionSpec<'a> {
    pub(super) state: &'a FlowState,
    pub(super) conn: u64,
    pub(super) decision: &'a Decision,
    /// The options `decision` was routed under.
    pub(super) live: &'a LiveOptions,
    pub(super) reply: &'a Arc<dyn UdpReply>,
    pub(super) scope: Option<&'a CancellationToken>,
    pub(super) target: UdpTarget,
    pub(super) via: Via,
    pub(super) closes: u64,
    /// When the attempt that made the spec runs out.
    pub(super) deadline: Instant,
}

pub(super) fn aborted() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

fn session_key(spec: &SessionSpec<'_>) -> SessionKey {
    let (state, conn, decision) = (spec.state, spec.conn, spec.decision);
    let multi = decision.leaf.multi_destination_udp();
    let exit = match spec.via {
        Via::Device => Exit::Device {
            v6: spec.target.addr.is_ipv6(),
        },
        Via::Leaf => Exit::Leaf,
        Via::Tailscale => Exit::Tailscale,
    };
    SessionKey {
        src: nat_src(state.meta.src, conn),
        conn,
        outbound: Arc::as_ptr(&decision.leaf).cast::<()>() as usize,
        exit,
        dst: (!multi).then(|| state.meta.dst.clone()),
    }
}

/// A session to be made, with the key made once from the decision it borrows.
pub(super) struct Keyed<'a> {
    spec: &'a SessionSpec<'a>,
    key: SessionKey,
}

impl<'a> Keyed<'a> {
    pub(super) fn of(spec: &'a SessionSpec<'a>) -> Self {
        let key = session_key(spec);
        Keyed { spec, key }
    }

    pub(super) fn key(&self) -> &SessionKey {
        &self.key
    }
}

pub(super) async fn session_for(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    spec: &SessionSpec<'_>,
) -> io::Result<(Arc<Session>, UdpTarget)> {
    let keyed = Keyed::of(spec);
    let key = keyed.key();
    let guard = loop {
        let wait = match inner.nat.slots.entry(key.clone()) {
            Entry::Occupied(entry) => match entry.get() {
                SessionSlot::Ready(s) => {
                    let session = s.clone();
                    drop(entry);
                    let target = session.inner.admit_udp(spec.target)?;
                    return Ok((session, target));
                }
                SessionSlot::Connecting(done) => done.clone(),
            },
            Entry::Vacant(entry) => {
                let done = Arc::new(CancellationToken::new());
                entry.insert(SessionSlot::Connecting(done.clone()));
                break SlotGuard(Some((inner.clone(), key.clone(), done)));
            }
        };
        timeout_at(spec.deadline, wait.cancelled())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    };
    let started = Instant::now();
    let before = spec
        .decision
        .smart
        .then(|| Before::now(inner, &runtime.outbounds));
    let (associated, target) = match associate(inner, runtime, spec).await {
        Ok(session) => session,
        Err(AssociateError::PreDial(err)) => return Err(err),
        Err(AssociateError::Dial(err)) => {
            report_dial_failed(inner, runtime, spec, &err, started, before);
            return Err(err);
        }
    };
    let wire = PendingWire::new(associated);
    let session = create(inner, keyed, wire).ok_or_else(aborted)?;
    start_receiving(inner, &session);
    #[cfg(test)]
    if let Some(hook) = lock(&inner.nat.before_plain_publish).take() {
        hook();
    }
    if !guard.publish_once(session.clone()) {
        return Err(aborted());
    }
    Ok((session, target))
}

/// Owned exclusively by the single initializer that inserted `SessionSlot::Connecting`.
struct SlotGuard(Option<(Arc<Inner>, SessionKey, Arc<CancellationToken>)>);

impl SlotGuard {
    fn publish_once(mut self, session: Arc<Session>) -> bool {
        let (inner, key, done) = self.0.take().expect("SlotGuard consumed once");
        let (prev, published) = match inner.nat.slots.entry(key) {
            Entry::Occupied(entry) if session.ended.load(Ordering::Acquire) => {
                (entry.remove(), false)
            }
            Entry::Occupied(mut entry) => (entry.insert(SessionSlot::Ready(session)), true),
            Entry::Vacant(_) => {
                unreachable!("sole Connecting owner holds slot until publish or drop")
            }
        };
        debug_assert!(matches!(prev, SessionSlot::Connecting(c) if Arc::ptr_eq(&c, &done)));
        done.cancel();
        published
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let Some((inner, key, done)) = self.0.take() else {
            return;
        };
        inner.nat.slots.remove_if(
            &key,
            |_, slot| matches!(slot, SessionSlot::Connecting(c) if Arc::ptr_eq(c, &done)),
        );
        done.cancel();
    }
}

struct PendingWire(Option<Arc<dyn PacketSession>>);

impl PendingWire {
    fn new(wire: Arc<dyn PacketSession>) -> Self {
        Self(Some(wire))
    }
}

impl Drop for PendingWire {
    fn drop(&mut self) {
        if let Some(wire) = self.0.take() {
            wire.close();
        }
    }
}

fn create(inner: &Arc<Inner>, keyed: Keyed<'_>, mut wire: PendingWire) -> Option<Arc<Session>> {
    let Keyed { spec, key } = keyed;
    let (state, decision, reply) = (spec.state, spec.decision, spec.reply);
    let leaf = &decision.leaf;
    tracing::info!("{}", decision.match_text(state, spec.live));

    let destination = server_host(&leaf.info().addr);
    let mut record = new_record(state, decision, destination, Some(spec.target.addr.ip()));
    let scope = spec.scope.cloned();
    if let Some(scope) = &scope {
        let record = Arc::get_mut(&mut record).expect("a new record has one owner");
        record.cancel = scope.child_token();
    }
    let registration = inner.table.register_since(record, spec.closes)?;
    let reply = SessionReply::open(reply);
    let now = inner.nat.now();
    Some(Arc::new(Session {
        scope,
        key,
        _leaf: Arc::downgrade(leaf),
        inner: wire.0.take().expect("the new session takes the wire once"),
        registration,
        reply,
        first_target: spec.target.addr,
        restore: Restores::default(),
        flows: Mutex::new(Some(HashMap::new())),
        last_active: AtomicU32::new(now),
        idle: AtomicU32::new(idle::ticks(idle::QUERY_IDLE)),
        overflow: Overflow::default(),
        ended: AtomicBool::new(false),
        replies: Mutex::new(None),
    }))
}

pub(super) fn check_loopback(
    loopback: &LoopbackGuard,
    is_local_ip: impl FnOnce(IpAddr) -> bool,
    meta: &FlowMeta,
) -> io::Result<()> {
    if meta.inbound.tcp_carried {
        loopback.check_flow(meta.src, meta.arrived_at())
    } else {
        loopback.check_udp_source(meta.src, is_local_ip)
    }
}

/// Only `Dial`, the outbound failing to associate, is reported as a failed connection.
#[derive(Debug)]
pub(super) enum AssociateError {
    PreDial(io::Error),
    Dial(io::Error),
}

pub(super) async fn associate(
    inner: &Arc<Inner>,
    runtime: &Runtime,
    spec: &SessionSpec<'_>,
) -> Result<(Arc<dyn PacketSession>, UdpTarget), AssociateError> {
    let (state, leaf) = (spec.state, &spec.decision.leaf);
    let deadline = spec.deadline;
    if spec.via == Via::Device {
        check_loopback(
            &inner.loopback,
            |ip| runtime.platform.is_local_ip(ip),
            &state.meta,
        )
        .map_err(AssociateError::PreDial)?;
    }
    let env = runtime.env_for(state);
    let cx = state
        .dial_cx(&env, spec.decision, deadline)
        .map_err(AssociateError::PreDial)?
        .with_source(state.meta.src)
        .with_trace(Some(&state.timing));
    state.timing.mark(ConnStep::DialStart);
    let UdpTarget { addr, exit } = spec.target;
    let hint = &Address::Socket(addr);
    let hint = UdpTarget { addr: hint, exit };
    let associating = spec.via.associate(leaf.as_ref(), &cx, hint);
    let (session, target) = timeout_at(deadline, associating)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
        .map_err(AssociateError::Dial)?;
    state.timing.mark(ConnStep::DialEnd);
    let exit = target.exit;
    Ok((session, UdpTarget { addr, exit }))
}

fn report_dial_failed(
    inner: &Inner,
    runtime: &Runtime,
    spec: &SessionSpec<'_>,
    err: &io::Error,
    started: Instant,
    before: Option<Before>,
) {
    let (state, decision) = (spec.state, spec.decision);
    if let Some(before) = before {
        before.report_to_smart(
            inner,
            &runtime.outbounds,
            &decision.chain,
            err,
            started.elapsed(),
        );
    }
    runtime.outbounds.note_dial_failed(
        &decision.chain,
        decision.leaf.info().kind,
        concord_common::Network::Udp,
        err,
    );
    tracing::warn!(
        "[UDP] dial {} {} --> {} error: {err}",
        decision.dial_label(),
        state.source_detail(),
        state.remote_text()
    );
    inner.table.failed(|| failed_record(state, decision, err));
}

/// The fast path polls inline with a waker nobody listens to: a socket that is
/// ready costs no task, and one that is not hands the packet to `drain_overflow`,
/// which polls with a real waker.
pub(super) fn send(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    payload: UdpPayload<'_>,
    target: UdpTarget,
) {
    session
        .last_active
        .store(inner.nat.now(), Ordering::Relaxed);
    if target.exit
        && session.inner.batches()
        && session.overflow.idle()
        && stage(inner, session, payload.as_slice(), target.addr)
    {
        return;
    }
    if is_staged(session) {
        flush_batch(inner);
    }
    let waiting = |payload: UdpPayload<'_>| [(Queued::unsent(payload.as_slice()), target)];
    if let Some(payload) = session.overflow.claim(payload, waiting) {
        start(inner, session, payload.into_packet(), target);
    }
}

/// Starts a waiting datagram, or queues it behind whoever is sending. False once the session is
/// over.
pub(super) fn dispatch(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    queued: Queued,
    target: UdpTarget,
) -> bool {
    match session.overflow.claim(queued, |queued| [(queued, target)]) {
        Some(queued) => start(inner, session, queued.into_packet(), target),
        None => true,
    }
}

/// Polls `packet` once for the holder of the send right, then passes the right on. False once
/// the session is over.
fn start(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    mut packet: PacketBuf,
    target: UdpTarget,
) -> bool {
    if session.cancelled() {
        session.overflow.clear();
        return false;
    }
    let bytes = packet.len() as u64;
    let unsent = match poll_inline(|cx| {
        session
            .inner
            .poll_target_with(cx, None, &mut packet, target)
    }) {
        Poll::Ready(Ok(())) => {
            session.registration.tracked().uploaded(bytes);
            None
        }
        Poll::Ready(Err(err)) if send_failed(inner, session, target.addr, &err) => {
            session.overflow.clear();
            return false;
        }
        Poll::Ready(Err(_)) => None,
        Poll::Pending => Some((Queued::Polled(packet), target)),
    };
    hand_over(inner, session, unsent.into_iter());
    true
}

/// Polls a send once from the reader's call, with no waker. Tokio's cooperative budget does not
/// apply: a spent budget returns `Pending` as a full socket does, nothing polls this again, and
/// the datagram would go to the overflow task for no reason.
pub(super) fn poll_inline<T>(poll: impl FnMut(&mut Context<'_>) -> Poll<T>) -> Poll<T> {
    let mut cx = Context::from_waker(Waker::noop());
    pin!(tokio::task::coop::unconstrained(poll_fn(poll))).poll(&mut cx)
}

/// The right to poll a session's wire, and the datagrams waiting for whoever holds it: a caller
/// while it tries one inline, then the drain task while anything waits. A wire may keep only the
/// last waker of a pending send, as a UDP socket does, so nothing else polls one.
#[derive(Default)]
pub(super) struct Overflow {
    pub(super) queue: Mutex<VecDeque<(Queued, UdpTarget)>>,
    /// Written only under `queue`.
    held: AtomicBool,
}

impl Overflow {
    /// Only a hint once read: `claim` decides who polls.
    pub(super) fn idle(&self) -> bool {
        !self.held.load(Ordering::Acquire)
    }

    /// Hands `datagrams` back with the right to poll, or queues them behind its holder.
    pub(super) fn claim<T, I: IntoIterator<Item = (Queued, UdpTarget)>>(
        &self,
        datagrams: T,
        waiting: impl FnOnce(T) -> I,
    ) -> Option<T> {
        let mut queue = lock(&self.queue);
        if !self.held.swap(true, Ordering::AcqRel) {
            return Some(datagrams);
        }
        let room = OVERFLOW_CAPACITY.saturating_sub(queue.len());
        queue.extend(waiting(datagrams).into_iter().take(room));
        None
    }

    /// Puts what the holder could not send ahead of what queued behind it. True when something
    /// waits, and the right passes to the drain task the caller then starts.
    fn hand_over(&self, unsent: impl DoubleEndedIterator<Item = (Queued, UdpTarget)>) -> bool {
        let mut queue = lock(&self.queue);
        for datagram in unsent.rev() {
            queue.push_front(datagram);
        }
        queue.truncate(OVERFLOW_CAPACITY);
        let waiting = !queue.is_empty();
        self.held.store(waiting, Ordering::Release);
        waiting
    }

    /// `None` ends the drain.
    fn pop(&self) -> Option<(Queued, UdpTarget)> {
        let mut queue = lock(&self.queue);
        let next = queue.pop_front();
        if next.is_none() {
            self.held.store(false, Ordering::Release);
        }
        next
    }

    pub(super) fn clear(&self) {
        let mut queue = lock(&self.queue);
        queue.clear();
        self.held.store(false, Ordering::Release);
    }
}

/// Gives up the right to poll, to a new drain task while anything waits.
pub(super) fn hand_over(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    unsent: impl DoubleEndedIterator<Item = (Queued, UdpTarget)>,
) {
    if session.overflow.hand_over(unsent) {
        let task = drain_overflow(inner.clone(), session.clone());
        inner.tasks.spawn_to_end(task);
    }
}

async fn drain_overflow(inner: Arc<Inner>, session: Arc<Session>) {
    let closed = session.registration.tracked().record.cancel.clone();
    loop {
        let Some((queued, target)) = session.overflow.pop() else {
            return;
        };
        let mut packet = queued.into_packet();
        let bytes = packet.len() as u64;
        // Not `send_packet`: its second attempt would start in the same poll, unchecked.
        let wire = &session.inner;
        let dst = Address::Socket(target.addr);
        let send = if target.exit {
            wire.send(&mut packet, &dst)
        } else {
            wire.send_target(&mut packet, target)
        };
        match until_cancelled(&closed, send).await {
            None => return session.overflow.clear(),
            Some(Ok(())) => session.registration.tracked().uploaded(bytes),
            Some(Err(err)) if send_failed(&inner, &session, target.addr, &err) => return,
            Some(Err(_)) => {}
        }
    }
}

/// Logs a failed send and retires the session when its socket is gone; true when it did.
pub(super) fn send_failed(
    inner: &Inner,
    session: &Session,
    target: impl std::fmt::Display,
    err: &io::Error,
) -> bool {
    tracing::debug!("[UDP] send to {target} failed: {err}");
    if !is_gone(err) {
        return false;
    }
    session.end(ConnEnd::of_error(err));
    retire(inner, session);
    true
}

/// The receive loop is parked on the dead session and only wakes on cancel, so the
/// next packet must not find this session in the table.
pub(super) fn retire(inner: &Inner, session: &Session) {
    forget_round_flow();
    session.close();
    inner.nat.end_session(session);
}
