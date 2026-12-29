use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::addr::unmap_socket;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::serve::{HeldUdp, InboundCx, ReloadOutcome, RunningUdpEndpoint, UdpServe};
use concord_common::{Address, FlowHandler, InboundKind, Special, Tasks};
use concord_platform::FdPressure;
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, oneshot};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::accept::accept_loop;
use crate::bind::{BindHost, BindKey, bind_tcp, bind_udp, bind_udp_alone, resolve_host};
use crate::ctx::{
    Auth, Client, Credentials, HANDSHAKE_TIMEOUT, ListenCtx, Live, Peer, Slot, Snapshot, TlsDialer,
};
use crate::listener::{ListenerId, NamedListener, ProxyAuth, Service, Sockets, Speaks, Tcp, Udp};
use crate::socks_udp::AssocGate;
use crate::spec::{Asks, Authenticator, Keepalive, ListenSpec, Policy};
use crate::transparent::{Transparent, handle_redir, handle_tproxy};
use crate::udp::UdpOut;
use crate::{ListenError, ListenerKind};
use crate::{http, socks};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub kind: ListenerKind,
    pub addr: SocketAddr,
}

/// A port is kept across a reload while all of these stay the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PortKey {
    bind: BindKey,
    sockets: Sockets,
    speaks: Speaks,
}

struct Port {
    key: PortKey,
    local: SocketAddr,
    slot: Arc<Slot>,
    tasks: Tasks,
    // Signal shutdown before dropping the endpoint's reload sender.
    _cancel: DropGuard,
    endpoint: Option<RunningUdpEndpoint>,
    handles: Vec<JoinHandle<()>>,
    released: Option<oneshot::Receiver<()>>,
}

impl Port {
    fn listening(&self) -> bool {
        self.handles.iter().any(|task| !task.is_finished())
    }
}

struct ListenerExit {
    label: String,
    local: SocketAddr,
    cancel: CancellationToken,
}

impl ListenerExit {
    fn spawn(
        self,
        tasks: &Tasks,
        run: impl Future<Output = ()> + Send + 'static,
    ) -> JoinHandle<()> {
        tasks.spawn(async move {
            let _exit = self;
            run.await;
        })
    }
}

impl Drop for ListenerExit {
    fn drop(&mut self) {
        let Self {
            label,
            local,
            cancel,
        } = self;
        if std::thread::panicking() {
            tracing::error!("{label} listener task panicked at {local}");
        } else if !cancel.is_cancelled() {
            tracing::error!("{label} listener task exited unexpectedly at {local}");
        }
    }
}

async fn drain_stops(ports: Vec<Port>) {
    // Drop every endpoint and cancellation guard before waiting for any port.
    let draining: Vec<_> = ports.into_iter().map(|p| (p.handles, p.released)).collect();
    for (handles, released) in draining {
        for task in handles {
            let _ = task.await;
        }
        if let Some(released) = released {
            let _ = released.await;
        }
    }
}

fn owner_cancellation(err: JoinError) -> JoinError {
    match err.try_into_panic() {
        Ok(payload) => std::panic::resume_unwind(payload),
        Err(cancelled) => cancelled,
    }
}

fn collect_wants(
    spec: &ListenSpec,
    named: Vec<NamedListener>,
    errors: &mut Vec<ListenError>,
) -> Vec<Want> {
    let mut wants = global_wants(spec, errors);
    wants.extend(named.into_iter().map(|listener| named_want(spec, listener)));
    let mut ids = HashSet::new();
    wants.retain(|want| {
        let first = ids.insert(want.id.clone());
        if !first {
            tracing::warn!("{} is listed twice; the second is not started", want.label);
        }
        first
    });
    wants
}

/// One listener as this reload asks for it.
struct Want {
    id: ListenerId,
    label: String,
    name: Arc<str>,
    udp_name: Arc<str>,
    special: Option<Arc<Special>>,
    service: Arc<Service>,
    binds: Vec<BindKey>,
}

fn default_handshake_quota() -> Arc<Quota> {
    let ceiling = concord_platform::fd_pressure_ceiling().unwrap_or(u64::MAX);
    Arc::new(Quota::new(ceiling))
}

struct ListenerRuntime {
    transparent: Option<Arc<dyn Transparent>>,
    assoc_gate: AssocGate,
    fd_pressure: Arc<FdPressure>,
    handshake_quota: Arc<Quota>,
}

/// Owns the accept tasks. Connections already accepted outlive their listener,
/// as they do when the Go core closes one, and end when the `Tasks` of the reconcile that
/// started the listener stop.
pub struct Listeners {
    runtime: Arc<ListenerRuntime>,
    running: Arc<Mutex<HashMap<ListenerId, Vec<Port>>>>,
}

impl Default for Listeners {
    fn default() -> Self {
        Self::new()
    }
}

impl Listeners {
    pub fn new() -> Self {
        Self::from_parts(None, default_handshake_quota())
    }

    pub fn native() -> Self {
        Self::with_transparent(Arc::new(crate::transparent::PlatformTransparent))
    }

    pub fn with_transparent(transparent: Arc<dyn Transparent>) -> Self {
        Self::from_parts(Some(transparent), default_handshake_quota())
    }

    fn from_parts(transparent: Option<Arc<dyn Transparent>>, handshake_quota: Arc<Quota>) -> Self {
        Listeners {
            runtime: Arc::new(ListenerRuntime {
                transparent,
                assoc_gate: AssocGate::default(),
                fd_pressure: Arc::new(FdPressure::new()),
                handshake_quota,
            }),
            running: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The global ports of `spec` alone; every other listener closes.
    pub async fn reconcile(
        &self,
        spec: &ListenSpec,
        handler: Arc<dyn FlowHandler>,
        tasks: Tasks,
    ) -> Vec<ListenError> {
        self.reconcile_with(spec, Vec::new(), handler, None, tasks)
            .await
    }

    /// Brings the listeners in line with `spec` and `named`. Updates are per-port atomic
    /// rather than whole-set atomic: a live port whose bind address, sockets and protocol are
    /// unchanged keeps its socket and serves the new generation; a changed port closes before
    /// rebinding; a port
    /// that fails to bind is omitted from the published listening set, reported in the returned
    /// errors, and retried on the next reload (matching mihomo `listener/listener.go`).
    /// Each port takes the auth, LAN ACL, handler and client TLS dialer as one snapshot with
    /// its own endpoint, and a client is admitted by what its port serves when it is checked;
    /// the ports dropped stop admitting before a kept port's slot takes the new snapshot, while a
    /// protocol's own UDP endpoint takes it through that endpoint's reload. Cancellation
    /// before acquiring the lock leaves the previous set untouched. The owner-runtime task
    /// holds the lock until the update completes, even if its join handle is dropped.
    pub async fn reconcile_with(
        &self,
        spec: &ListenSpec,
        named: Vec<NamedListener>,
        handler: Arc<dyn FlowHandler>,
        tls: Option<Arc<dyn TlsDialer>>,
        tasks: Tasks,
    ) -> Vec<ListenError> {
        let snapshot = Arc::new(Snapshot {
            handler,
            policy: Arc::new(Policy::from_spec(spec)),
            tls,
        });
        let mut errors = Vec::new();
        let wants = collect_wants(spec, named, &mut errors);
        let mut running = self.running.clone().lock_owned().await;
        let runtime = self.runtime.clone();
        let owner = tasks.clone();
        owner
            .spawn_to_end_join(async move {
                runtime
                    .reconcile(&mut running, wants, snapshot, &tasks, errors)
                    .await
            })
            .await
            .unwrap_or_else(|err| {
                let err = owner_cancellation(err);
                vec![ListenError::new(
                    ListenerId::Default("reload"),
                    "profile listener",
                    "owner runtime".to_string(),
                    io::Error::new(io::ErrorKind::Interrupted, err),
                )]
            })
    }

    /// Stop on the caller's lifecycle runtime, which must remain active through the drain.
    pub async fn stop_all(&self, owner: &Tasks) {
        let mut running = self.running.clone().lock_owned().await;
        if running.is_empty() {
            return;
        }
        let ports: Vec<Port> = running.drain().flat_map(|(_, ports)| ports).collect();
        if let Err(err) = owner
            .spawn_to_end_join(async move {
                drain_stops(ports).await;
                drop(running);
            })
            .await
        {
            let err = owner_cancellation(err);
            tracing::warn!(%err, "listener owner runtime stopped before draining listeners");
        }
    }

    pub async fn bound(&self) -> Vec<Bound> {
        let running = self.running.lock().await;
        ListenerKind::ALL
            .into_iter()
            .filter_map(|kind| {
                let port = running
                    .get(&ListenerId::Global(kind))?
                    .iter()
                    .find(|port| port.listening())?;
                Some(Bound {
                    kind,
                    addr: port.local,
                })
            })
            .collect()
    }

    /// The addresses `id` listens on, in the order its ports were bound.
    pub async fn local_addrs(&self, id: &ListenerId) -> Vec<SocketAddr> {
        let running = self.running.lock().await;
        running
            .get(id)
            .map(|ports| {
                ports
                    .iter()
                    .filter(|port| port.listening())
                    .map(|port| port.local)
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn bound_addr(tcp: Option<SocketAddr>, udp: Option<&UdpSocket>) -> io::Result<SocketAddr> {
    match (tcp, udp) {
        (Some(local), _) => Ok(local),
        (None, Some(udp)) => udp.local_addr(),
        (None, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no network to listen on",
        )),
    }
}

impl ListenerRuntime {
    async fn reconcile(
        &self,
        running: &mut HashMap<ListenerId, Vec<Port>>,
        wants: Vec<Want>,
        snapshot: Arc<Snapshot>,
        tasks: &Tasks,
        mut errors: Vec<ListenError>,
    ) -> Vec<ListenError> {
        let mut old = std::mem::take(running);
        let mut kept = Vec::new();
        let mut pending = Vec::new();
        let mut dropped = Vec::new();
        for want in wants.into_iter().map(Arc::new) {
            let mut previous = old.remove(&want.id).unwrap_or_default();
            let (sockets, speaks) = (want.service.sockets(), want.service.speaks());
            for bind in &want.binds {
                let key = PortKey {
                    bind: *bind,
                    sockets,
                    speaks,
                };
                match previous.iter().position(|port| {
                    port.key == key && !port.handles.iter().any(JoinHandle::is_finished)
                }) {
                    Some(at) => {
                        let port = previous.swap_remove(at);
                        let live = self.live(&want, key.bind.mark, &port.tasks, &snapshot);
                        kept.push((want.clone(), port, live));
                    }
                    None => pending.push((want.clone(), key)),
                }
            }
            dropped.extend(previous);
        }
        dropped.extend(old.into_values().flatten());

        drain_stops(dropped).await;

        let mut rebinds = Vec::new();
        let mut remaining = Vec::with_capacity(kept.len());
        for (want, port, live) in kept {
            let restart = match (&port.endpoint, want.service.endpoint()) {
                (Some(endpoint), Some(service)) => {
                    endpoint.reload(service, live.cx.clone()) != ReloadOutcome::Applied
                }
                _ => false,
            };
            if restart {
                pending.push((want, port.key));
                rebinds.push(port);
            } else {
                remaining.push((port.slot.clone(), live));
                running.entry(want.id.clone()).or_default().push(port);
            }
        }
        drain_stops(rebinds).await;

        for (want, key) in pending {
            match self.start(&want, key, tasks, &snapshot) {
                Ok(port) => {
                    tracing::info!("{} proxy listening at: {}", want.label, port.local);
                    running.entry(want.id.clone()).or_default().push(port);
                }
                Err(err) => {
                    errors.push(ListenError::new(
                        want.id.clone(),
                        &want.label,
                        describe(&key.bind),
                        err,
                    ));
                }
            }
        }
        for (slot, live) in remaining {
            slot.store(live);
        }
        errors
    }

    fn live(&self, want: &Want, mark: u32, tasks: &Tasks, snapshot: &Arc<Snapshot>) -> Arc<Live> {
        let ctx = |name: &Arc<str>| {
            Arc::new(ListenCtx {
                snapshot: snapshot.clone(),
                name: name.clone(),
                special: want.special.clone(),
            })
        };
        let auth = match want.service.auth() {
            None | Some(ProxyAuth::Global) => Auth::Global,
            Some(ProxyAuth::Open) => Auth::Open,
            Some(ProxyAuth::Own(users)) => Authenticator::new(users).map_or(Auth::Open, Auth::Own),
        };
        Arc::new(Live {
            tcp: ctx(&want.name),
            udp: ctx(&want.udp_name),
            auth,
            service: want.service.clone(),
            mark,
            assoc_gate: self.assoc_gate.clone(),
            cx: Arc::new(InboundCx {
                name: want.name.clone(),
                special: want.special.clone(),
                handler: snapshot.handler.clone(),
                tasks: tasks.clone(),
            }),
        })
    }

    fn start(
        &self,
        want: &Want,
        key: PortKey,
        tasks: &Tasks,
        snapshot: &Arc<Snapshot>,
    ) -> io::Result<Port> {
        let PortKey { bind, sockets, .. } = key;
        let transparent = if sockets.needs_transparent() {
            Some(self.transparent.clone().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "not supported on this platform")
            })?)
        } else {
            None
        };
        let tcp = match sockets.tcp {
            Tcp::None => None,
            Tcp::TProxy => Some(bind_tcp(&bind, transparent.as_deref())?),
            Tcp::Plain | Tcp::Redirect => Some(bind_tcp(&bind, None)?),
        };
        let tcp_local = tcp.as_ref().map(|tcp| tcp.local_addr()).transpose()?;
        let udp = match (sockets.udp, tcp_local) {
            (Udp::Plain | Udp::Endpoint, Some(local)) => Some(bind_udp(local, None, bind.mark)?),
            (Udp::Plain | Udp::Endpoint, None) => Some(bind_udp_alone(&bind)?),
            _ => None,
        };
        let local = bound_addr(tcp_local, udp.as_ref())?;
        let transparent_udp = match transparent
            .clone()
            .filter(|_| sockets.udp == Udp::Transparent)
        {
            Some(transparent) => match bind_udp(local, Some(transparent.as_ref()), bind.mark) {
                Ok(socket) => Some((transparent, socket)),
                // The port serves TCP whatever its UDP does, as mihomo's `redir-port` and
                // `tproxy-port` (`listener/listener.go:238-241,435-438`).
                Err(err) => {
                    tracing::warn!("{} UDP listener failed: {err}", want.label);
                    None
                }
            },
            None => None,
        };

        let live = self.live(want, bind.mark, tasks, snapshot);
        let cancel = tasks.child_token();
        let slot = Arc::new(Slot::new(live.clone(), cancel.clone()));
        let mut handles = Vec::new();
        let (endpoint, udp) = match (udp, want.service.endpoint()) {
            (Some(socket), Some(service)) => {
                let (running, serve) = service.start(socket.into_std()?, live.cx.clone())?;
                (Some(running), Some(serve))
            }
            (Some(socket), None) => {
                let (socket, released) = HeldUdp::new(socket);
                let out = UdpOut::new(socket, tasks.with_stop(cancel.clone()));
                let run = crate::udp::run(slot.clone(), out, cancel.clone());
                (None, Some(UdpServe::with_release(Box::pin(run), released)))
            }
            (None, _) => (None, None),
        };
        let exit = || ListenerExit {
            label: want.label.clone(),
            local,
            cancel: cancel.clone(),
        };
        let released = udp.and_then(|serve| {
            let (run, released) = serve.into_parts();
            handles.push(exit().spawn(tasks, run));
            released
        });
        if let Some((transparent, socket)) = transparent_udp {
            let run = crate::tproxy_udp::run(
                slot.clone(),
                socket,
                transparent,
                self.fd_pressure.clone(),
                cancel.clone(),
                tasks.clone(),
            );
            handles.push(exit().spawn(tasks, run));
        }
        if let Some(listener) = tcp {
            let accept_slot = slot.clone();
            let connections = tasks.clone();
            let fd_pressure = self.fd_pressure.clone();
            let handshake_quota = self.handshake_quota.clone();
            let run = accept_loop(listener, cancel.clone(), move |stream, from| {
                if fd_pressure.should_block() {
                    drop(stream);
                    return;
                }
                let Some(permit) = handshake_quota.try_acquire_owned(1) else {
                    drop(stream);
                    return;
                };
                connections.spawn(serve_conn(
                    accept_slot.clone(),
                    stream,
                    from,
                    transparent.clone(),
                    local,
                    permit,
                    handshake_quota.clone(),
                ));
            });
            handles.push(exit().spawn(tasks, run));
        }
        Ok(Port {
            key,
            local,
            slot,
            tasks: tasks.clone(),
            endpoint,
            _cancel: cancel.drop_guard(),
            handles,
            released,
        })
    }
}

fn global_wants(spec: &ListenSpec, errors: &mut Vec<ListenError>) -> Vec<Want> {
    let host = resolve_host(spec.allow_lan, &spec.bind_address);
    let mut wants = Vec::new();
    for kind in ListenerKind::ALL {
        let Some(port) = spec.port(kind) else {
            continue;
        };
        let id = ListenerId::Global(kind);
        let host = match &host {
            Ok(host) => *host,
            Err(err) => {
                errors.push(ListenError::new(
                    id,
                    kind.label(),
                    spec.bind_address.clone(),
                    io::Error::new(err.kind(), err.to_string()),
                ));
                continue;
            }
        };
        let udp_name = match kind {
            ListenerKind::Mixed => ListenerKind::Socks.inbound_name(),
            ListenerKind::Redir => ListenerKind::TProxy.inbound_name(),
            _ => kind.inbound_name(),
        };
        wants.push(Want {
            id,
            label: kind.label().to_owned(),
            name: Arc::from(kind.inbound_name()),
            udp_name: Arc::from(udp_name),
            special: None,
            service: Arc::new(Service::global(kind)),
            binds: vec![BindKey {
                host,
                port,
                mptcp: spec.mptcp && kind != ListenerKind::TProxy,
                mark: 0,
            }],
        });
    }
    wants
}

/// Go's `net.Listen` on an unspecified address takes both families, as the wildcard does.
fn named_want(spec: &ListenSpec, listener: NamedListener) -> Want {
    let service = Arc::new(listener.service);
    let mptcp = spec.mptcp && service.sockets().tcp != Tcp::TProxy;
    let binds = listener
        .binds
        .iter()
        .map(|addr| BindKey {
            host: if addr.ip().is_unspecified() {
                BindHost::Wildcard
            } else {
                BindHost::Ip(addr.ip())
            },
            port: addr.port(),
            mptcp,
            mark: listener.routing_mark,
        })
        .collect();
    Want {
        id: listener.id,
        label: listener.label,
        udp_name: listener.name.clone(),
        name: listener.name,
        special: listener.special,
        service,
        binds,
    }
}

fn describe(key: &BindKey) -> String {
    match key.host {
        BindHost::Wildcard => format!(":{}", key.port),
        BindHost::Ip(ip) => SocketAddr::new(ip, key.port).to_string(),
    }
}

fn configure(stream: &TcpStream, keepalive: Option<Keepalive>) {
    let _ = stream.set_nodelay(true);
    if let Some(Keepalive { idle, interval }) = keepalive {
        let probe = TcpKeepalive::new().with_time(idle).with_interval(interval);
        let _ = SockRef::from(stream).set_tcp_keepalive(&probe);
    }
}

async fn first_byte(stream: &TcpStream) -> Option<u8> {
    let mut first = [0u8; 1];
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first)).await {
        Ok(Ok(1)) => Some(first[0]),
        _ => None,
    }
}

async fn serve_socks(
    (port, live): (&Arc<Slot>, &Live),
    stream: TcpStream,
    peer: Peer,
    bind_local: SocketAddr,
    creds: impl Asks,
    permit: OwnedQuotaGuard,
    handshake_quota: Arc<Quota>,
) {
    match first_byte(&stream).await {
        Some(4) => socks::handle_socks4(&live.tcp, stream, peer, creds).await,
        Some(5) => {
            socks::handle_socks5((port, live), stream, peer, bind_local, creds, permit).await
        }
        Some(_) if matches!(&*live.service, Service::Mixed { .. }) => {
            http::serve(
                live.tcp.clone(),
                stream,
                peer,
                creds,
                permit,
                handshake_quota,
            )
            .await;
        }
        _ => {}
    }
}

async fn serve_conn(
    port: Arc<Slot>,
    stream: TcpStream,
    from: SocketAddr,
    transparent: Option<Arc<dyn Transparent>>,
    listener: SocketAddr,
    permit: OwnedQuotaGuard,
    handshake_quota: Arc<Quota>,
) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let peer = Peer {
        src: unmap_socket(from),
        local: unmap_socket(local),
    };
    let Some(live) = port.admitting() else {
        return;
    };
    let ctx = &live.tcp;
    let policy = &ctx.snapshot.policy;
    let ip = peer.src.ip();
    let proxy = live.service.auth().is_some();
    if proxy && !live.auth.lan_check().allows(policy, ip) {
        return;
    }
    configure(&stream, policy.keepalive);
    let creds = Credentials { port: &port, ip };

    match &*live.service {
        Service::Mixed { .. } | Service::Socks { .. } => {
            serve_socks(
                (&port, &live),
                stream,
                peer,
                local,
                creds,
                permit,
                handshake_quota,
            )
            .await
        }
        Service::Http(_) => {
            http::serve(ctx.clone(), stream, peer, creds, permit, handshake_quota).await
        }
        Service::Redir { .. } => {
            if let Some(transparent) = transparent {
                handle_redir(ctx, stream, peer, transparent.as_ref()).await;
            }
        }
        Service::TProxy { .. } => handle_tproxy(ctx, stream, peer, listener),
        Service::Tunnel { target, .. } => tunnel(ctx, stream, peer, target.clone()),
        Service::Protocol(protocol) => {
            if let Some(service) = protocol.stream.clone() {
                let _ = timeout(
                    HANDSHAKE_TIMEOUT,
                    service.serve(stream, peer, live.cx.clone()),
                )
                .await;
            }
        }
    }
}

fn tunnel(ctx: &ListenCtx, stream: TcpStream, peer: Peer, target: Address) {
    let meta = ctx.tcp_meta(InboundKind::Tunnel, &peer, target, Client::default());
    ctx.hand_off(meta, Box::new(stream));
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "loopback test clients connect directly"
)]
mod tests {
    use std::net::UdpSocket as StdUdpSocket;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use concord_common::serve::{
        OnUdp, Protocol, ServeFuture, StartedUdp, UdpEndpoint, UdpEndpointService, UdpReload,
    };
    use concord_common::{BoxStream, FlowMeta, UdpFlow, UdpPayload, UdpReply};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, watch};

    use super::*;

    struct TaggedHandler {
        /// The users it takes connections from, `|` between them; empty takes anyone.
        expected_user: &'static str,
        hits: AtomicUsize,
        mismatch: AtomicBool,
    }

    impl FlowHandler for TaggedHandler {
        fn handle_tcp(&self, meta: FlowMeta, mut stream: BoxStream) {
            if !self.expected_user.is_empty()
                && !self
                    .expected_user
                    .split('|')
                    .any(|user| meta.inbound.user.as_deref() == Some(user))
            {
                self.mismatch.store(true, Ordering::SeqCst);
            }
            self.hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        }

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
        }
    }

    struct GateEndpoint {
        tag: &'static [u8],
        key: u64,
        stop_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    impl UdpEndpoint for GateEndpoint {
        fn start(
            self: Arc<Self>,
            socket: StdUdpSocket,
            cx: Arc<InboundCx>,
        ) -> io::Result<StartedUdp<UdpReload<Self>>> {
            socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(socket)?;
            let key = self.key;
            let stop_gate = self.stop_gate.clone();
            let (tx, mut rx) = watch::channel((self, cx));
            let reload: UdpReload<Self> = Box::new(move |next, cx| {
                if next.key != key || tx.send((next, cx)).is_err() {
                    return ReloadOutcome::Rebind;
                }
                ReloadOutcome::Applied
            });
            let fut = Box::pin(async move {
                let (mut serving, _cx) = rx.borrow_and_update().clone();
                let mut buf = [0u8; 64];
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() {
                                if let Some((entered, release)) = stop_gate {
                                    entered.notify_one();
                                    release.notified().await;
                                }
                                return;
                            }
                            (serving, _) = rx.borrow_and_update().clone();
                        }
                        got = socket.recv_from(&mut buf) => {
                            let Ok((n, from)) = got else { return; };
                            if &buf[..n] == b"exit" { return; }
                            let mut reply = serving.tag.to_vec();
                            reply.push(b':');
                            reply.extend_from_slice(&buf[..n]);
                            let _ = socket.send_to(&reply, from).await;
                        }
                    }
                }
            });
            Ok((reload, UdpServe::in_task(fut)))
        }
    }

    fn named_endpoint(
        name: &str,
        bind: SocketAddr,
        tag: &'static [u8],
        key: u64,
        stop_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    ) -> NamedListener {
        NamedListener {
            id: ListenerId::Named(name.into()),
            name: name.into(),
            label: format!("{name} listener"),
            binds: vec![bind],
            routing_mark: 0,
            special: None,
            service: Service::Protocol(Protocol {
                kind: InboundKind::Hysteria2,
                stream: None,
                udp: Some(OnUdp::Endpoint(UdpEndpointService::new(GateEndpoint {
                    tag,
                    key,
                    stop_gate,
                }))),
            }),
        }
    }

    async fn udp_roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(payload, addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP echo timed out")
            .unwrap();
        buf[..n].to_vec()
    }

    struct NeverAdmits(Arc<Notify>);

    impl concord_common::serve::StreamService for NeverAdmits {
        fn serve(self: Arc<Self>, stream: TcpStream, _: Peer, _: Arc<InboundCx>) -> ServeFuture {
            Box::pin(async move {
                let _held = stream;
                self.0.notify_one();
                std::future::pending().await
            })
        }
    }

    #[tokio::test]
    async fn a_pending_serve_future_keeps_its_handshake_permit() {
        let listeners = Listeners::from_parts(None, Arc::new(Quota::new(1)));
        let tasks = Tasks::current(Default::default(), Default::default());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let addr = SocketAddr::from(([127, 0, 0, 1], concord_test_support::port_to_bind_later()));
        let serving = Arc::new(Notify::new());
        let mut listener = named_endpoint("pending", addr, b"", 1, None);
        listener.service = Service::Protocol(Protocol {
            kind: InboundKind::Trojan,
            stream: Some(Arc::new(NeverAdmits(serving.clone()))),
            udp: None,
        });
        let errors = listeners
            .reconcile_with(
                &ListenSpec::default(),
                vec![listener],
                handler,
                None,
                tasks.clone(),
            )
            .await;
        assert!(errors.is_empty(), "{errors:?}");

        let _first = TcpStream::connect(addr).await.unwrap();
        timeout(Duration::from_secs(2), serving.notified())
            .await
            .unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_secs(2), second.read(&mut byte))
            .await
            .expect("the second connection was admitted past a full quota")
            .unwrap();
        assert_eq!(read, 0);
        listeners.stop_all(&tasks).await;
    }

    #[tokio::test]
    async fn same_address_reload_waits_for_the_last_udp_holder() {
        let listeners = Listeners::new();
        let tasks = Tasks::current(Default::default(), Default::default());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let want = named_want(
            &ListenSpec::default(),
            named_endpoint("rebind", addr, b"new", 1, None),
        );
        let id = want.id.clone();
        let snapshot = Snapshot::unset();
        let cancel = tasks.child_token();
        let (held, released) = HeldUdp::new(socket);
        let tracker = tokio_util::task::TaskTracker::new();
        let serving = Tasks::current(tracker.clone(), cancel.clone());
        let task = serving.spawn(std::future::pending());
        cancel.cancel();
        tracker.close();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .unwrap();
        // The cancelled service is gone. Only the external holder has the descriptor.
        let port = Port {
            key: PortKey {
                bind: want.binds[0],
                sockets: Sockets {
                    tcp: Tcp::None,
                    udp: Udp::Plain,
                },
                speaks: want.service.speaks(),
            },
            local: addr,
            slot: Arc::new(Slot::new(
                listeners.runtime.live(&want, 0, &tasks, &snapshot),
                CancellationToken::new(),
            )),
            tasks: tasks.clone(),
            endpoint: None,
            _cancel: cancel.drop_guard(),
            handles: vec![task],
            released: Some(released),
        };
        let mut running = HashMap::from([(id, vec![port])]);
        let mut reload = std::pin::pin!(listeners.runtime.reconcile(
            &mut running,
            vec![want],
            snapshot,
            &tasks,
            Vec::new(),
        ));
        assert!(
            futures_util::poll!(&mut reload).is_pending(),
            "reload attempted to bind while the old UDP socket was still held"
        );
        drop(held);
        assert!(
            timeout(Duration::from_secs(2), reload)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(udp_roundtrip(addr, b"ping").await, b"new:ping");
    }

    #[tokio::test]
    async fn cancelling_reload_and_stop_preserve_port_ownership() {
        let listeners = Listeners::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let h1 = Arc::new(TaggedHandler {
            expected_user: "u1",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let applied_addr =
            SocketAddr::from(([127, 0, 0, 1], concord_test_support::port_to_bind_later()));
        let rebind_addr =
            SocketAddr::from(([127, 0, 0, 1], concord_test_support::port_to_bind_later()));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let spec1 = ListenSpec {
            mixed_port: Some(0),
            http_port: Some(0),
            authentication: vec![("u1".into(), "p1".into())],
            ..Default::default()
        };
        let named1 = vec![
            named_endpoint("ep-applied", applied_addr, b"v1", 1, None),
            named_endpoint(
                "ep-rebind",
                rebind_addr,
                b"v1",
                1,
                Some((entered.clone(), release.clone())),
            ),
        ];
        assert!(
            listeners
                .reconcile_with(&spec1, named1, h1.clone(), None, tasks.clone())
                .await
                .is_empty()
        );
        assert_eq!(udp_roundtrip(applied_addr, b"ping").await, b"v1:ping");
        assert_eq!(udp_roundtrip(rebind_addr, b"ping").await, b"v1:ping");

        let h2 = Arc::new(TaggedHandler {
            expected_user: "u2",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec2 = ListenSpec {
            http_port: Some(0),
            socks_port: Some(0),
            authentication: vec![("u2".into(), "p2".into())],
            ..Default::default()
        };
        let named2 = vec![
            named_endpoint("ep-applied", applied_addr, b"v2", 1, None),
            named_endpoint(
                "ep-rebind",
                rebind_addr,
                b"v2",
                2,
                Some((entered.clone(), release.clone())),
            ),
        ];

        let slots = |running: &HashMap<ListenerId, Vec<Port>>| -> Vec<Arc<Slot>> {
            running
                .values()
                .flatten()
                .map(|port| port.slot.clone())
                .collect()
        };
        let verify = |slots: &[Arc<Slot>], user: &[u8], pass: &[u8]| {
            slots.iter().all(|slot| {
                let policy = slot.load().tcp.snapshot.policy.clone();
                let loopback = std::net::Ipv4Addr::LOCALHOST.into();
                policy
                    .authenticator(loopback)
                    .is_some_and(|auth| auth.verify(user, pass))
            })
        };
        let before = slots(&*listeners.running.lock().await);
        let mut fut =
            Box::pin(listeners.reconcile_with(&spec2, named2, h2.clone(), None, tasks.clone()));
        tokio::select! {
            _ = &mut fut => panic!("reconcile finished before rebind stop barrier was released"),
            () = entered.notified() => {}
        }
        assert!(
            verify(&before, b"u1", b"p1"),
            "a port took the new snapshot before the port transitions completed"
        );
        drop(fut);
        release.notify_one();

        let kinds: Vec<_> = listeners
            .bound()
            .await
            .into_iter()
            .map(|b| b.kind)
            .collect();
        assert_eq!(
            kinds,
            [ListenerKind::Http, ListenerKind::Socks],
            "cancelled reconcile must finish committing the complete new port set"
        );
        assert_eq!(
            listeners
                .local_addrs(&ListenerId::Named("ep-rebind".into()))
                .await,
            vec![rebind_addr]
        );
        assert_eq!(udp_roundtrip(applied_addr, b"hi").await, b"v2:hi");
        assert_eq!(udp_roundtrip(rebind_addr, b"hi").await, b"v2:hi");
        let after = slots(&*listeners.running.lock().await);
        assert!(verify(&after, b"u2", b"p2"));

        let mut stop = Box::pin(listeners.stop_all(&tasks));
        tokio::select! {
            () = &mut stop => panic!("stop finished while the old endpoint held its socket"),
            result = timeout(Duration::from_secs(2), entered.notified()) => result.unwrap(),
        }
        drop(stop);
        assert!(
            listeners.running.try_lock().is_err(),
            "dropping stop_all unlocked the live endpoint"
        );
        release.notify_one();

        let named = vec![named_endpoint("ep-rebind", rebind_addr, b"v3", 3, None)];
        let errors = timeout(
            Duration::from_secs(2),
            listeners.reconcile_with(&ListenSpec::default(), named, h2, None, tasks.clone()),
        )
        .await
        .unwrap();
        assert!(errors.is_empty(), "same-port reload failed: {errors:?}");
        assert_eq!(udp_roundtrip(rebind_addr, b"hi").await, b"v3:hi");
        listeners.stop_all(&tasks).await;
        tracker.close();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .expect("listener task outlived stop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_reconcile_outside_runtime_commits_on_owner_handle() {
        let listeners = Listeners::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop);
        let h1 = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let rebind_addr =
            SocketAddr::from(([127, 0, 0, 1], concord_test_support::port_to_bind_later()));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let named1 = vec![named_endpoint(
            "ep",
            rebind_addr,
            b"v1",
            1,
            Some((entered.clone(), release.clone())),
        )];
        assert!(
            listeners
                .reconcile_with(
                    &ListenSpec::default(),
                    named1,
                    h1.clone(),
                    None,
                    tasks.clone()
                )
                .await
                .is_empty()
        );

        let named2 = vec![named_endpoint("ep", rebind_addr, b"v2", 2, None)];
        let spec2 = ListenSpec {
            http_port: Some(0),
            ..Default::default()
        };
        let mut fut = Box::pin(listeners.reconcile_with(&spec2, named2, h1, None, tasks.clone()));
        tokio::select! {
            _ = &mut fut => panic!("reconcile finished before barrier was released"),
            () = entered.notified() => {}
        }
        // Drop the future on an OS thread with NO Tokio runtime entered.
        std::thread::scope(|scope| {
            scope.spawn(move || drop(fut));
        });
        release.notify_one();

        let kinds: Vec<_> = listeners
            .bound()
            .await
            .into_iter()
            .map(|b| b.kind)
            .collect();
        assert_eq!(kinds, [ListenerKind::Http]);
        assert_eq!(udp_roundtrip(rebind_addr, b"ok").await, b"v2:ok");
        listeners.stop_all(&tasks).await;
        tracker.close();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .expect("commit and listener tasks outlived stop");
    }

    #[tokio::test]
    async fn reconcile_reports_cancelled_owner_runtime_as_listen_error() {
        let tasks = tokio::task::spawn_blocking(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            Tasks::new(
                Default::default(),
                Default::default(),
                runtime.handle().clone(),
            )
        })
        .await
        .unwrap();
        let listeners = Listeners::new();
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec = ListenSpec {
            http_port: Some(0),
            socks_port: Some(0),
            ..Default::default()
        };

        let errors = listeners.reconcile(&spec, handler, tasks.clone()).await;
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].id, ListenerId::Default("reload"));
        assert_eq!(errors[0].source.kind(), io::ErrorKind::Interrupted);
        assert!(listeners.bound().await.is_empty());
    }

    #[tokio::test]
    async fn stop_all_after_the_listening_runtime_ended_frees_the_address_for_a_new_start() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let ended = Tasks::new(
            tokio_util::task::TaskTracker::new(),
            CancellationToken::new(),
            runtime.handle().clone(),
        );
        let listeners = Listeners::new();
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec = ListenSpec {
            http_port: Some(0),
            ..Default::default()
        };
        assert!(
            listeners
                .reconcile(&spec, handler.clone(), ended.clone())
                .await
                .is_empty()
        );
        let bound = listeners.bound().await;
        assert_eq!(bound.len(), 1);
        let addr = bound[0].addr;

        tokio::task::spawn_blocking(move || drop(runtime))
            .await
            .unwrap();
        listeners.stop_all(&ended).await;
        assert!(listeners.bound().await.is_empty());

        let tasks = Tasks::current(
            tokio_util::task::TaskTracker::new(),
            CancellationToken::new(),
        );
        let again = ListenSpec {
            http_port: Some(addr.port()),
            ..Default::default()
        };
        assert!(
            listeners
                .reconcile(&again, handler.clone(), tasks.clone())
                .await
                .is_empty()
        );
        assert_eq!(listeners.bound().await[0].addr, addr);
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"CONNECT example.com:80 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        assert_eq!(handler.hits.load(Ordering::SeqCst), 1);
        listeners.stop_all(&tasks).await;
    }

    #[tokio::test]
    async fn listener_exit_panicking_udp_is_logged_before_stop_and_rebound_alongside_tcp() {
        struct Panicking(Arc<AtomicBool>);

        impl Transparent for Panicking {
            fn original_dst(&self, _conn: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
                Err(io::ErrorKind::Unsupported.into())
            }
            fn make_transparent(&self, _socket: &socket2::Socket, _is_v6: bool) -> io::Result<()> {
                Ok(())
            }
            fn prepare_udp(&self, _socket: &socket2::Socket, _is_v6: bool) -> io::Result<()> {
                Ok(())
            }
            fn recv_udp(
                &self,
                _socket: &tokio::net::UdpSocket,
                _buf: &mut [u8],
            ) -> io::Result<crate::transparent::TproxyDatagram> {
                self.0.store(true, Ordering::SeqCst);
                panic!("recv_udp exploded");
            }
            fn reply_socket(
                &self,
                _from: SocketAddr,
                _to: SocketAddr,
            ) -> io::Result<std::net::UdpSocket> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard =
            tracing::subscriber::set_default(crate::log_capture::EventCapture(events.clone()));
        let reached = Arc::new(AtomicBool::new(false));
        let listeners = Listeners::with_transparent(Arc::new(Panicking(reached.clone())));
        let tasks = Tasks::current(
            tokio_util::task::TaskTracker::new(),
            CancellationToken::new(),
        );
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec = ListenSpec {
            tproxy_port: Some(concord_test_support::port_to_bind_later()),
            ..Default::default()
        };
        assert!(
            listeners
                .reconcile(&spec, handler.clone(), tasks.clone())
                .await
                .is_empty()
        );
        let addr = listeners.bound().await[0].addr;
        StdUdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .send_to(b"x", addr)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !reached.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(listeners.bound().await[0].addr, addr);
        {
            let captured = concord_common::sync::lock(&events);
            assert!(
                captured
                    .iter()
                    .any(|(level, text)| *level == tracing::Level::ERROR
                        && text.contains("TProxy listener task panicked")
                        && text.contains(&addr.to_string())),
                "{captured:?}"
            );
            assert!(
                captured
                    .iter()
                    .all(|(_, text)| !text.contains("recv_udp exploded")),
                "{captured:?}"
            );
        }
        reached.store(false, Ordering::SeqCst);
        assert!(
            listeners
                .reconcile(&spec, handler, tasks.clone())
                .await
                .is_empty()
        );
        StdUdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .send_to(b"x", addr)
            .unwrap();
        timeout(Duration::from_secs(2), async {
            while !reached.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("dead UDP was retained");
        listeners.stop_all(&tasks).await;
    }

    struct BrokenDatagram;

    impl concord_common::serve::DatagramService for BrokenDatagram {
        fn open(
            &self,
            _: &mut concord_common::PacketBuf,
            _: SocketAddr,
        ) -> Option<concord_common::serve::Opened> {
            panic!("private payload");
        }
    }

    #[tokio::test]
    async fn listener_exit_plain_udp_retries_a_failed_same_address_rebind() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard =
            tracing::subscriber::set_default(crate::log_capture::EventCapture(events.clone()));
        let listeners = Listeners::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let addr = StdUdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let spec = ListenSpec::default();
        let reload = || {
            let mut listener = named_endpoint("plain", addr, b"", 1, None);
            listener.service = Service::Protocol(Protocol {
                kind: InboundKind::Trojan,
                stream: None,
                udp: Some(OnUdp::Datagram(Arc::new(BrokenDatagram))),
            });
            listeners.reconcile_with(&spec, vec![listener], handler.clone(), None, tasks.clone())
        };
        assert!(reload().await.is_empty());
        tracker.close();
        StdUdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .send_to(b"x", addr)
            .unwrap();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .unwrap();
        let occupied = StdUdpSocket::bind(addr).unwrap();
        assert_eq!(reload().await.len(), 1);
        let id = ListenerId::Named("plain".into());
        assert!(listeners.local_addrs(&id).await.is_empty());
        drop(occupied);
        assert!(reload().await.is_empty());
        assert_eq!(listeners.local_addrs(&id).await, [addr]);
        listeners.stop_all(&tasks).await;
        let captured = concord_common::sync::lock(&events);
        let mut errors = captured
            .iter()
            .filter(|(level, _)| *level == tracing::Level::ERROR);
        let (_, msg) = errors.next().expect("missing plain UDP error");
        assert!(
            msg.contains("plain")
                && msg.contains(&addr.to_string())
                && !msg.contains("private payload"),
            "{msg}"
        );
        assert!(errors.next().is_none(), "{captured:?}");
    }

    #[tokio::test]
    async fn listener_exit_endpoint_return_is_reported_and_hidden_until_reload() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard =
            tracing::subscriber::set_default(crate::log_capture::EventCapture(events.clone()));
        let listeners = Listeners::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let addr = StdUdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let spec = ListenSpec::default();
        let reload = || {
            listeners.reconcile_with(
                &spec,
                vec![named_endpoint("ep", addr, b"ok", 1, None)],
                handler.clone(),
                None,
                tasks.clone(),
            )
        };
        assert!(reload().await.is_empty());
        tracker.close();
        StdUdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .send_to(b"exit", addr)
            .unwrap();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .unwrap();
        assert!(
            listeners
                .local_addrs(&ListenerId::Named("ep".into()))
                .await
                .is_empty()
        );
        assert!(
            concord_common::sync::lock(&events)
                .iter()
                .any(|(level, msg)| *level == tracing::Level::ERROR
                    && msg.contains("ep")
                    && msg.contains(&addr.to_string())
                    && msg.contains("exited unexpectedly"))
        );
        assert!(reload().await.is_empty());
        assert_eq!(udp_roundtrip(addr, b"x").await, b"ok:x");
        listeners.stop_all(&tasks).await;
        assert_eq!(
            concord_common::sync::lock(&events)
                .iter()
                .filter(|(level, _)| *level == tracing::Level::ERROR)
                .count(),
            1
        );
    }

    struct FakeTransparent {
        fail_udp: bool,
    }

    impl Transparent for FakeTransparent {
        fn original_dst(&self, _conn: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn make_transparent(&self, _socket: &socket2::Socket, _is_v6: bool) -> io::Result<()> {
            Ok(())
        }
        fn prepare_udp(&self, _socket: &socket2::Socket, _is_v6: bool) -> io::Result<()> {
            if self.fail_udp {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "transparent udp failed",
                ));
            }
            Ok(())
        }
        fn recv_udp(
            &self,
            _socket: &tokio::net::UdpSocket,
            _buf: &mut [u8],
        ) -> io::Result<crate::transparent::TproxyDatagram> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn reply_socket(
            &self,
            _from: SocketAddr,
            _to: SocketAddr,
        ) -> io::Result<std::net::UdpSocket> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[tokio::test]
    async fn a_transparent_port_serves_tcp_when_its_transparent_udp_fails() {
        let listeners = Listeners::with_transparent(Arc::new(FakeTransparent { fail_udp: true }));
        let tasks = Tasks::current(Default::default(), Default::default());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let redir = ListenSpec {
            redir_port: Some(0),
            ..Default::default()
        };
        let tproxy = ListenSpec {
            tproxy_port: Some(0),
            ..Default::default()
        };
        for (spec, kind) in [(redir, ListenerKind::Redir), (tproxy, ListenerKind::TProxy)] {
            let errors = listeners
                .reconcile(&spec, handler.clone(), tasks.clone())
                .await;
            assert!(errors.is_empty(), "{errors:?}");
            let bound = listeners.bound().await;
            assert_eq!(bound.len(), 1);
            assert_eq!(bound[0].kind, kind);
            TcpStream::connect(bound[0].addr).await.unwrap();
            std::net::UdpSocket::bind(bound[0].addr).expect("the failed UDP socket is not held");
            listeners.stop_all(&tasks).await;
        }
    }

    #[tokio::test]
    async fn a_tproxy_port_holds_its_udp_socket_until_stopped() {
        let listeners = Listeners::with_transparent(Arc::new(FakeTransparent { fail_udp: false }));
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec = ListenSpec {
            tproxy_port: Some(0),
            ..Default::default()
        };

        let errors = listeners.reconcile(&spec, handler, tasks.clone()).await;
        assert!(errors.is_empty(), "{errors:?}");
        let bound = listeners.bound().await;
        assert_eq!(bound.len(), 1);
        assert!(
            std::net::UdpSocket::bind(bound[0].addr).is_err(),
            "a TProxy port must own its UDP socket"
        );

        listeners.stop_all(&tasks).await;
        std::net::UdpSocket::bind(bound[0].addr).expect("stop must release the UDP port");
        tracker.close();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .expect("tproxy listener tasks outlived stop");
    }

    #[tokio::test]
    async fn handshake_admission_quota_caps_concurrent_handshakes_and_readmits_after_release() {
        let listeners = Listeners::from_parts(None, Arc::new(Quota::new(2)));
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec = ListenSpec {
            mixed_port: Some(0),
            ..Default::default()
        };
        let errors = listeners.reconcile(&spec, handler, tasks.clone()).await;
        assert!(errors.is_empty(), "{errors:?}");
        let addr = listeners.bound().await[0].addr;
        let base_tasks = tracker.len();

        let stall1 = TcpStream::connect(addr).await.unwrap();
        let stall2 = TcpStream::connect(addr).await.unwrap();
        let wait_tasks = |want: usize| {
            let tracker = tracker.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while tracker.len() != want {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for {want} tasks (got {})",
                        tracker.len()
                    );
                    tokio::task::yield_now().await;
                }
            }
        };
        wait_tasks(base_tasks + 2).await;

        let mut excess = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let closed = timeout(Duration::from_secs(2), excess.read(&mut byte))
            .await
            .expect("excess handshake timed out")
            .unwrap();
        assert_eq!(
            closed, 0,
            "connection beyond handshake quota must be closed immediately"
        );
        assert_eq!(tracker.len(), base_tasks + 2);

        drop(stall1);
        wait_tasks(base_tasks + 1).await;

        let connect_socks = || async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0u8; 2];
            stream.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            let req = [5, 1, 0, 1, 127, 0, 0, 1, 0, 80];
            stream.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            stream.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0);
            stream
        };

        let mut admitted = connect_socks().await;
        admitted.write_all(b"hi").await.unwrap();
        let mut echo = [0u8; 2];
        admitted.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hi");

        let mut second = connect_socks().await;
        second.write_all(b"yo").await.unwrap();
        second.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"yo");

        drop(stall2);
        drop(admitted);
        drop(second);
        listeners.stop_all(&tasks).await;
        tracker.close();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .expect("a listener task outlived its stop");
    }

    #[tokio::test]
    async fn concurrent_reloads_between_two_logins_hand_on_only_their_users() {
        let listeners = Arc::new(Listeners::new());
        let h1 = Arc::new(TaggedHandler {
            expected_user: "u1|u2",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let h2 = Arc::new(TaggedHandler {
            expected_user: "u1|u2",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec1 = ListenSpec {
            socks_port: Some(0),
            authentication: vec![("u1".into(), "p1".into())],
            ..Default::default()
        };
        let tasks = Tasks::current(Default::default(), Default::default());
        assert!(
            listeners
                .reconcile(&spec1, h1.clone(), tasks.clone())
                .await
                .is_empty()
        );
        let addr = listeners.bound().await[0].addr;
        let port = addr.port();
        let spec1 = ListenSpec {
            socks_port: Some(port),
            authentication: vec![("u1".into(), "p1".into())],
            ..Default::default()
        };
        let spec2 = ListenSpec {
            socks_port: Some(port),
            authentication: vec![("u2".into(), "p2".into())],
            ..Default::default()
        };

        let stop = Arc::new(AtomicBool::new(false));
        let reloader = tokio::spawn({
            let listeners = listeners.clone();
            let stop = stop.clone();
            let h1 = h1.clone();
            let h2 = h2.clone();
            let tasks = tasks.clone();
            async move {
                let mut turn = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    if turn.is_multiple_of(2) {
                        let _ = listeners.reconcile(&spec2, h2.clone(), tasks.clone()).await;
                    } else {
                        let _ = listeners.reconcile(&spec1, h1.clone(), tasks.clone()).await;
                    }
                    turn += 1;
                }
            }
        });

        let mut clients = Vec::new();
        for (user, pass) in [("u1", "p1"), ("u2", "p2")] {
            clients.push(tokio::spawn(async move {
                for _ in 0..30 {
                    let Ok(mut stream) = TcpStream::connect(addr).await else {
                        continue;
                    };
                    let mut req = Vec::new();
                    req.extend_from_slice(&[5, 1, 2]);
                    if stream.write_all(&req).await.is_err() {
                        continue;
                    }
                    let mut method = [0u8; 2];
                    if stream.read_exact(&mut method).await.is_err() || method != [5, 2] {
                        continue;
                    }
                    let mut auth = vec![1, user.len() as u8];
                    auth.extend_from_slice(user.as_bytes());
                    auth.push(pass.len() as u8);
                    auth.extend_from_slice(pass.as_bytes());
                    if stream.write_all(&auth).await.is_err() {
                        continue;
                    }
                    let mut auth_rep = [0u8; 2];
                    if stream.read_exact(&mut auth_rep).await.is_err() || auth_rep != [1, 0] {
                        continue;
                    }
                    let connect_req = [5, 1, 0, 1, 127, 0, 0, 1, 0, 80];
                    if stream.write_all(&connect_req).await.is_err() {
                        continue;
                    }
                    let mut rep = [0u8; 10];
                    if tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rep))
                        .await
                        .is_ok_and(|res| res.is_ok())
                    {
                        let _ = stream.write_all(b"ok").await;
                        let mut echo = [0u8; 2];
                        let _ = stream.read_exact(&mut echo).await;
                    }
                }
            }));
        }

        for client in clients {
            client.await.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        reloader.await.unwrap();

        assert!(
            !h1.mismatch.load(Ordering::SeqCst) && !h2.mismatch.load(Ordering::SeqCst),
            "a connection reached a handler as neither user while the listener was reloaded"
        );
        assert!(h1.hits.load(Ordering::SeqCst) + h2.hits.load(Ordering::SeqCst) > 0);
        listeners.stop_all(&tasks).await;
    }

    /// A connection to the SOCKS listener at `addr` that has been asked to log in.
    async fn greeted(addr: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&[5, 1, 2]).await.unwrap();
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 2]);
        stream
    }

    async fn logs_in(mut stream: TcpStream, user: &str, pass: &str) -> bool {
        let mut login = vec![1, user.len() as u8];
        login.extend_from_slice(user.as_bytes());
        login.push(pass.len() as u8);
        login.extend_from_slice(pass.as_bytes());
        stream.write_all(&login).await.unwrap();
        let mut answer = [0u8; 2];
        stream.read_exact(&mut answer).await.is_ok() && answer == [1, 0]
    }

    #[tokio::test]
    async fn a_login_is_checked_against_the_policy_in_force_when_it_is_presented() {
        let listeners = Listeners::new();
        let tasks = Tasks::current(Default::default(), Default::default());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let spec = |user: &str, port| ListenSpec {
            socks_port: Some(port),
            authentication: vec![(user.into(), "pass".into())],
            ..Default::default()
        };
        let first = spec("old", 0);
        let errors = listeners
            .reconcile(&first, handler.clone(), tasks.clone())
            .await;
        assert!(errors.is_empty());
        let addr = listeners.bound().await[0].addr;
        let kept = spec("old", addr.port());
        assert!(
            listeners
                .reconcile(&kept, handler.clone(), tasks.clone())
                .await
                .is_empty()
        );
        let (first, second) = (greeted(addr).await, greeted(addr).await);

        let again = spec("new", addr.port());
        assert!(
            listeners
                .reconcile(&again, handler, tasks.clone())
                .await
                .is_empty()
        );
        assert_eq!(listeners.bound().await[0].addr, addr);
        assert!(!logs_in(first, "old", "pass").await);
        assert!(logs_in(second, "new", "pass").await);
        listeners.stop_all(&tasks).await;
    }

    fn named_proxy(service: Service, bind: SocketAddr, proxy: &str) -> NamedListener {
        NamedListener {
            id: ListenerId::Named("in".into()),
            name: "in".into(),
            label: "in listener".into(),
            binds: vec![bind],
            routing_mark: 0,
            special: Some(Arc::new(Special {
                proxy: Some(proxy.into()),
                rules: None,
            })),
            service,
        }
    }

    fn socks_of(users: &[(&str, &str)]) -> Service {
        let users = users
            .iter()
            .map(|(user, pass)| ((*user).into(), (*pass).into()))
            .collect();
        Service::Socks {
            auth: ProxyAuth::Own(users),
            udp: false,
        }
    }

    /// A port bound for `service` once, then pinned to the address it got.
    async fn pinned(
        listeners: &Listeners,
        service: impl Fn() -> Service,
        handler: Arc<dyn FlowHandler>,
        tasks: &Tasks,
    ) -> SocketAddr {
        let spec = ListenSpec::default();
        let any = "127.0.0.1:0".parse().unwrap();
        let named = vec![named_proxy(service(), any, "A")];
        let errors =
            (listeners.reconcile_with(&spec, named, handler.clone(), None, tasks.clone())).await;
        assert!(errors.is_empty(), "{errors:?}");
        let addr = listeners.local_addrs(&ListenerId::Named("in".into())).await[0];
        let named = vec![named_proxy(service(), addr, "A")];
        let errors = (listeners.reconcile_with(&spec, named, handler, None, tasks.clone())).await;
        assert!(errors.is_empty(), "{errors:?}");
        addr
    }

    #[tokio::test]
    async fn a_listener_that_comes_to_speak_another_protocol_lets_no_old_login_through() {
        let listeners = Listeners::new();
        let tasks = Tasks::current(Default::default(), Default::default());
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let socks = || socks_of(&[("user", "pass")]);
        let addr = pinned(&listeners, socks, handler.clone(), &tasks).await;
        let begun = greeted(addr).await;

        let http = vec![named_proxy(
            Service::Http(ProxyAuth::Own(Vec::new())),
            addr,
            "A",
        )];
        let spec = ListenSpec::default();
        let errors = (listeners.reconcile_with(&spec, http, handler, None, tasks.clone())).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert!(
            !logs_in(begun, "user", "guess").await,
            "a SOCKS5 login begun before the listener turned HTTP took the HTTP policy"
        );
        listeners.stop_all(&tasks).await;
    }

    /// The `proxy` of each connection handed to it.
    #[derive(Default)]
    struct Routes(std::sync::Mutex<Vec<Option<Arc<str>>>>, Notify);

    impl FlowHandler for Routes {
        fn handle_tcp(&self, meta: FlowMeta, _stream: BoxStream) {
            let proxy = meta
                .inbound
                .special
                .and_then(|special| special.proxy.clone());
            self.0.lock().unwrap().push(proxy);
            self.1.notify_one();
        }

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
        }
    }

    #[tokio::test]
    async fn a_socks5_connect_goes_where_the_listener_that_let_it_in_sends_it() {
        let listeners = Listeners::new();
        let tasks = Tasks::current(Default::default(), Default::default());
        let (before, after) = (Arc::new(Routes::default()), Arc::new(Routes::default()));
        let socks = || socks_of(&[("user", "pass")]);
        let addr = pinned(&listeners, socks, before.clone(), &tasks).await;
        let mut client = greeted(addr).await;
        client
            .write_all(&[1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's'])
            .await
            .unwrap();
        let mut answer = [0u8; 2];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [1, 0]);

        let moved = vec![named_proxy(socks_of(&[("other", "word")]), addr, "B")];
        let spec = ListenSpec::default();
        let errors =
            (listeners.reconcile_with(&spec, moved, after.clone(), None, tasks.clone())).await;
        assert!(errors.is_empty(), "{errors:?}");
        client
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert!(reply.is_empty(), "dropped unanswered, it closes: {reply:?}");
        let handed = async {
            tokio::select! {
                () = before.1.notified() => {}
                () = after.1.notified() => {}
            }
        };
        timeout(Duration::from_secs(2), handed).await.unwrap();
        assert_eq!(*before.0.lock().unwrap(), [Some("A".into())]);
        assert!(after.0.lock().unwrap().is_empty());
        listeners.stop_all(&tasks).await;
    }

    #[test]
    fn the_default_handshake_quota_is_the_descriptor_ceiling() {
        let ceiling = concord_platform::fd_pressure_ceiling().unwrap_or(u64::MAX);
        assert_eq!(default_handshake_quota().limit(), ceiling);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_accept_under_descriptor_pressure_is_closed() {
        let mut listeners = Listeners::new();
        Arc::get_mut(&mut listeners.runtime).unwrap().fd_pressure =
            Arc::new(FdPressure::with_limit_source(Box::new(|| Some(1))));
        let spec = ListenSpec {
            http_port: Some(concord_test_support::port_to_bind_later()),
            ..Default::default()
        };
        let handler = Arc::new(TaggedHandler {
            expected_user: "",
            hits: AtomicUsize::new(0),
            mismatch: AtomicBool::new(false),
        });
        let tasks = Tasks::current(Default::default(), Default::default());
        let errors = listeners.reconcile(&spec, handler, tasks.clone()).await;
        assert!(errors.is_empty(), "{errors:?}");
        let addr = listeners.bound().await[0].addr;
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", addr.port()))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("a pressured accept must be closed");
        assert!(!matches!(read, Ok(1..)));
        listeners.stop_all(&tasks).await;
    }
}
