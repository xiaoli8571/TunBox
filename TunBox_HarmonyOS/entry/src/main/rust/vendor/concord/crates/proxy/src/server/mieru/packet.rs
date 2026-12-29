use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant as StdInstant;

use concord_common::Tasks;
use concord_common::addr::unmap;
use concord_common::serve::{
    HeldUdp, InboundCx, Peer, ReloadOutcome, StartedUdp, UdpEndpoint, UdpReload, UdpServe,
};
use concord_common::task::until_cancelled;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::auth::{new_session_id, valid_server_direction};
use super::udp_session::ServerUdpRole;
use super::{Shared, serve_over_udp};
use crate::mieru::MTU;
use crate::mieru::meta::{self, Meta, NONCE_LEN};
use crate::mieru::packet::{
    Datagrams, EVENT_QUEUE, INBOUND_QUEUE, Inbound, NON_HEADER, OUT_QUEUE, TICK, parse_payload,
};
use crate::mieru::session::Session;
use crate::mieru::stream::MieruStream;
use crate::mieru::underlay::{Link, Out};
use crate::util::lock;

pub(super) struct MieruUdp {
    shared: Arc<Shared>,
}

pub(super) struct PortSocket {
    udp: HeldUdp,
    stop: CancellationToken,
}

impl MieruUdp {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        MieruUdp { shared }
    }
}

impl UdpEndpoint for MieruUdp {
    fn start(
        self: Arc<Self>,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<UdpReload<Self>>> {
        socket.set_nonblocking(true)?;
        let (udp, released) = HeldUdp::new(UdpSocket::from_std(socket)?);
        let bound = udp.socket().local_addr()?;
        let stop = cx.tasks.child_token();
        let stop_guard = stop.clone().drop_guard();
        let socket = Arc::new(PortSocket { udp, stop });
        let (tx, current) = watch::channel((self.shared.clone(), cx));
        let reload: UdpReload<Self> = Box::new(move |next, cx| {
            let _guard = &stop_guard;
            if tx.send((next.shared.clone(), cx)).is_ok() {
                ReloadOutcome::Applied
            } else {
                ReloadOutcome::Rebind
            }
        });
        let fut = Box::pin(udp_loop(socket, bound, current));
        Ok((reload, UdpServe::with_release(fut, released)))
    }
}

#[derive(Clone)]
struct UdpHandle {
    datagrams: Arc<Datagrams>,
    inbound: mpsc::Sender<Inbound>,
}

#[derive(Default)]
pub(super) struct SessionTable {
    peers: HashMap<SocketAddr, HashMap<u32, UdpHandle>>,
}

impl SessionTable {
    fn of_peer(&self, peer: SocketAddr) -> Vec<Arc<Datagrams>> {
        self.peers
            .get(&peer)
            .into_iter()
            .flat_map(HashMap::values)
            .map(|handle| handle.datagrams.clone())
            .collect()
    }

    fn session(&self, peer: SocketAddr, id: u32) -> Option<UdpHandle> {
        self.peers.get(&peer)?.get(&id).cloned()
    }

    pub(super) fn remove(&mut self, peer: SocketAddr, id: u32) {
        if let Some(sessions) = self.peers.get_mut(&peer) {
            sessions.remove(&id);
            if sessions.is_empty() {
                self.peers.remove(&peer);
            }
        }
    }

    fn prune_closed(&mut self) {
        self.peers.retain(|_, sessions| {
            sessions.retain(|_, handle| !handle.inbound.is_closed());
            !sessions.is_empty()
        });
    }
}

pub(super) async fn send_datagram(
    socket: &PortSocket,
    bound_v6: bool,
    datagram: &[u8],
    peer: SocketAddr,
) -> io::Result<()> {
    let target = match (bound_v6, peer) {
        (true, SocketAddr::V4(v4)) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        (_, peer) => peer,
    };
    match until_cancelled(&socket.stop, socket.udp.socket().send_to(datagram, target)).await {
        Some(Ok(_)) => Ok(()),
        Some(Err(err))
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Some(Err(err)) => Err(err),
        None => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

async fn udp_loop(
    socket: Arc<PortSocket>,
    bound: SocketAddr,
    current: watch::Receiver<(Arc<Shared>, Arc<InboundCx>)>,
) {
    let bound_v6 = bound.is_ipv6();
    let local = SocketAddr::new(unmap(bound.ip()), bound.port());
    let die = &socket.stop;
    let stop_on_exit = die.clone().drop_guard();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let mut buf = vec![0u8; 2048];
    let mut clean = tokio::time::interval(TICK);

    loop {
        tokio::select! {
            () = die.cancelled() => break,
            _ = clean.tick() => {
                lock(&table).prune_closed();
            }
            got = socket.udp.socket().recv_from(&mut buf) => {
                let (len, from) = match got {
                    Ok(got) => got,
                    Err(err) if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                    ) => continue,
                    Err(err) => {
                        tracing::debug!(%err, "mieru server: udp recv failed");
                        break;
                    }
                };
                let peer = SocketAddr::new(unmap(from.ip()), from.port());
                let Some(raw) = buf.get(..len) else { continue };
                let (shared, cx) = current.borrow().clone();
                let dispatch = DispatchCx {
                    shared: &shared,
                    socket: &socket,
                    bound_v6,
                    local,
                    table: &table,
                    cx: &cx,
                };
                handle_packet(&dispatch, peer, raw).await;
            }
        }
    }

    drop(stop_on_exit);
    lock(&table).peers.clear();
}

struct DispatchCx<'a> {
    shared: &'a Arc<Shared>,
    socket: &'a Arc<PortSocket>,
    bound_v6: bool,
    local: SocketAddr,
    table: &'a Arc<Mutex<SessionTable>>,
    cx: &'a Arc<InboundCx>,
}

async fn handle_packet(dcx: &DispatchCx<'_>, peer: SocketAddr, raw: &[u8]) {
    if raw.len() < NON_HEADER {
        return;
    }
    let (header, rest) = raw.split_at(NON_HEADER);
    let (nonce, _) = header.split_at(NONCE_LEN);

    let Some((meta, datagrams, session)) = authenticate(dcx, peer, header) else {
        return;
    };
    if dcx
        .shared
        .replays
        .packet
        .is_duplicate(header, Some(peer), StdInstant::now())
    {
        return;
    }
    if !valid_server_direction(&meta) {
        return;
    }
    let Ok(payload) = parse_payload(&datagrams.cipher, nonce, meta, rest) else {
        return;
    };
    let seg = Inbound { meta, payload };

    if let Some(inbound) = session {
        let _ = inbound.try_send(seg);
        return;
    }
    match meta {
        Meta::Session {
            kind: meta::OPEN_REQUEST,
            ..
        } => {
            if let Some(id) = new_session_id(&meta) {
                open_udp_session(dcx, peer, id, datagrams, seg);
            }
        }
        Meta::Data { id, unack, .. } => {
            if let Ok(close) = datagrams.session(meta::CLOSE_REQUEST, id, unack, &[]) {
                let _ = send_datagram(dcx.socket, dcx.bound_v6, &close, peer).await;
            }
        }
        _ => {}
    }
}

/// Reads a datagram's header. A session's id takes only what that session's own key opens,
/// and comes with its inbound queue; anything for a free id is for the current users to
/// admit, as the user the returned builder answers as.
fn authenticate(
    dcx: &DispatchCx<'_>,
    peer: SocketAddr,
    header: &[u8],
) -> Option<(Meta, Arc<Datagrams>, Option<mpsc::Sender<Inbound>>)> {
    let (nonce, sealed_meta) = header.split_at(NONCE_LEN);
    let open = |datagrams: &Datagrams| datagrams.cipher.open(nonce, sealed_meta).ok();
    let session = |meta: &Meta| {
        let (Meta::Session { id, .. } | Meta::Data { id, .. }) = *meta;
        lock(dcx.table).session(peer, id)
    };

    // Any key of the source's sessions reads the id.
    let held = lock(dcx.table).of_peer(peer);
    let read = held
        .iter()
        .find_map(|datagrams| Some((datagrams, open(datagrams)?)));
    if let Some((reader, bytes)) = read
        && let Ok(named) = Meta::decode(&bytes)
        && let Some(own) = session(&named)
    {
        // The builder that read the header holds the session's key if it is the session's own.
        let meta = if Arc::ptr_eq(reader, &own.datagrams) {
            named
        } else {
            Meta::decode(&open(&own.datagrams)?).ok()?
        };
        return Some((meta, own.datagrams, Some(own.inbound)));
    }

    let hit =
        dcx.shared
            .users
            .discover(header, dcx.shared.user_hint_is_mandatory, meta::unix_now())?;
    let meta = Meta::decode(&hit.meta_bytes).ok()?;
    if session(&meta).is_some() {
        return None;
    }
    // A user and key this source already uses keep their builder, whose nonce pattern may
    // apply to its first packet only.
    let datagrams = held
        .into_iter()
        .find(|held| {
            held.user == hit.user && *held.pattern == *dcx.shared.pattern && open(held).is_some()
        })
        .unwrap_or_else(|| {
            Arc::new(Datagrams::new(
                &hit.key,
                &hit.user,
                dcx.shared.pattern.clone(),
                MTU,
            ))
        });
    Some((meta, datagrams, None))
}

fn open_udp_session(
    dcx: &DispatchCx<'_>,
    peer_src: SocketAddr,
    id: u32,
    datagrams: Arc<Datagrams>,
    first: Inbound,
) {
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
    let (out_tx, out_rx) = mpsc::channel(OUT_QUEUE);
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
    let _ = inbound_tx.try_send(first);
    match lock(dcx.table).peers.entry(peer_src).or_default().entry(id) {
        Entry::Occupied(_) => return,
        Entry::Vacant(slot) => slot.insert(UdpHandle {
            datagrams: datagrams.clone(),
            inbound: inbound_tx,
        }),
    };
    let user = datagrams.user.clone();
    let role = ServerUdpRole {
        socket: Arc::downgrade(dcx.socket),
        bound_v6: dcx.bound_v6,
        peer: peer_src,
        datagrams,
        table: dcx.table.clone(),
        die: dcx.socket.stop.clone(),
        client_low_entropy: false,
        tasks: dcx.cx.tasks.clone(),
    };
    let session = Session::new(role, id, events_tx, inbound_rx);
    spawn_session(&dcx.cx.tasks, dcx.socket.stop.clone(), session, out_rx);
    let stream = MieruStream::accepted(id, Arc::new(UdpSessionLink), (out_tx, events_rx));
    let peer = Peer {
        src: peer_src,
        local: dcx.local,
    };
    dcx.cx
        .tasks
        .spawn(serve_over_udp(stream, user, peer, dcx.cx.clone()));
}

/// The session ends with the port as well as the engine, which also stops the delivery of
/// what it received to a reader that never comes.
fn spawn_session(
    tasks: &Tasks,
    port: CancellationToken,
    session: Session<ServerUdpRole>,
    out_rx: mpsc::Receiver<Out>,
) -> JoinHandle<()> {
    tasks.spawn(async move {
        until_cancelled(&port, session.run(out_rx)).await;
    })
}

struct UdpSessionLink;

impl Link for UdpSessionLink {}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "the test binds a loopback UDP socket"
)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    use super::*;
    use crate::mieru::cipher::PacketCipher;
    use crate::mieru::pattern::Pattern;

    fn datagrams() -> Arc<Datagrams> {
        let pattern = Arc::new(Pattern::parse("").unwrap());
        Arc::new(Datagrams::new(&[0; 32], "alice", pattern, MTU))
    }

    struct Closed {
        stream: MieruStream,
        running: tokio::task::JoinHandle<()>,
        table: Arc<Mutex<SessionTable>>,
        peer: SocketAddr,
        port: CancellationToken,
    }

    /// A session closed, by the peer or by a shutdown here, while its second chunk still
    /// waits to be read.
    async fn closed_unread(by_peer: bool) -> Closed {
        let (udp, _released) = HeldUdp::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let socket = Arc::new(PortSocket {
            udp,
            stop: CancellationToken::new(),
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pattern = Pattern::parse("").unwrap();
        let cipher = PacketCipher::new(&[0; 32], "alice", pattern.nonce.clone());
        let tasks = Tasks::current(Default::default(), Default::default());
        let (events, events_rx) = mpsc::channel(1);
        let (out, out_rx) = mpsc::channel(OUT_QUEUE);
        let (inbound, inbound_rx) = mpsc::channel(4);
        let session_segment = |kind, seq| Inbound {
            meta: Meta::Session {
                kind,
                id: 1,
                seq,
                status: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            payload: Vec::new(),
        };
        let data_segment = |seq| Inbound {
            meta: Meta::Data {
                kind: meta::DATA_C2S,
                id: 1,
                seq,
                unack: 0,
                window: 4096,
                fragment: 0,
                prefix_len: 0,
                payload_len: 1,
                suffix_len: 0,
                low: Default::default(),
            },
            payload: vec![0],
        };
        for segment in [
            session_segment(meta::OPEN_REQUEST, 0),
            data_segment(1),
            data_segment(2),
        ] {
            inbound.try_send(segment).ok().unwrap();
        }
        let close = session_segment(meta::CLOSE_REQUEST, 3);
        if by_peer {
            inbound.try_send(close).ok().unwrap();
        }
        let peer = client.local_addr().unwrap();
        let table = Arc::new(Mutex::new(SessionTable::default()));
        lock(&table).peers.entry(peer).or_default().insert(
            1,
            UdpHandle {
                datagrams: datagrams(),
                inbound,
            },
        );
        let role = ServerUdpRole {
            socket: Arc::downgrade(&socket),
            bound_v6: false,
            peer,
            datagrams: datagrams(),
            table: table.clone(),
            die: socket.stop.clone(),
            client_low_entropy: false,
            tasks: tasks.clone(),
        };
        let session = Session::new(role, 1, events, inbound_rx);
        let mut stream = MieruStream::accepted(1, Arc::new(UdpSessionLink), (out, events_rx));
        let running = spawn_session(&tasks, socket.stop.clone(), session, out_rx);
        if !by_peer {
            // Both chunks are in before the close can be seen.
            let mut acked = [0; 2048];
            while {
                tokio::time::timeout(Duration::from_secs(5), client.recv(&mut acked))
                    .await
                    .expect("the data is acknowledged")
                    .unwrap();
                let sealed = &acked[NONCE_LEN..NON_HEADER];
                let reply = cipher.open(&acked[..NONCE_LEN], sealed).unwrap();
                !matches!(Meta::decode(&reply).unwrap(), Meta::Data { unack: 3, .. })
            } {}
            stream.shutdown().await.unwrap();
        }
        let told = if by_peer {
            meta::CLOSE_RESPONSE
        } else {
            meta::CLOSE_REQUEST
        };

        let mut buf = [0; 2048];
        loop {
            tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
                .await
                .expect("the peer is told")
                .unwrap();
            let sealed = &buf[NONCE_LEN..NON_HEADER];
            let reply = cipher.open(&buf[..NONCE_LEN], sealed).unwrap();
            if matches!(
                Meta::decode(&reply).unwrap(),
                Meta::Session { kind, .. } if kind == told
            ) {
                break;
            }
        }
        Closed {
            stream,
            running,
            table,
            peer,
            port: socket.stop.clone(),
        }
    }

    #[tokio::test]
    async fn a_write_after_the_peer_closed_fails_while_its_data_is_undelivered() {
        let Closed {
            mut stream,
            running,
            ..
        } = closed_unread(true).await;
        assert!(!running.is_finished(), "delivery is not held back");
        let err = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        running.abort();
    }

    #[tokio::test]
    async fn a_shutdown_after_the_peer_closed_succeeds_and_the_data_is_still_read() {
        let Closed {
            mut stream,
            running,
            ..
        } = closed_unread(true).await;
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [0, 0]);
        running.await.unwrap();
    }

    #[tokio::test]
    async fn a_closed_session_leaves_the_table_before_its_data_is_read() {
        for by_peer in [false, true] {
            let mut closed = closed_unread(by_peer).await;
            let left = async {
                while lock(&closed.table).session(closed.peer, 1).is_some() {
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), left)
                .await
                .unwrap_or_else(|_| panic!("the id stays taken, by the peer: {by_peer}"));
            assert!(!closed.running.is_finished(), "delivery is not held back");
            let mut got = Vec::new();
            closed.stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, [0, 0], "closed by the peer: {by_peer}");
        }
    }

    #[tokio::test]
    async fn stopping_the_port_ends_a_delivery_nobody_reads() {
        let closed = closed_unread(false).await;
        closed.port.cancel();
        tokio::time::timeout(Duration::from_secs(5), closed.running)
            .await
            .expect("the delivery ends")
            .unwrap();
    }

    #[tokio::test]
    async fn port_stop_releases_socket_held_by_a_pending_detached_close_reply() {
        let (ready, socket) = oneshot::channel();
        let (finish, keep_alive) = oneshot::channel::<()>();
        // Keep the socket on an undriven reactor so a real send_to stays pending.
        let reactor = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let socket = {
                let _entered = runtime.enter();
                UdpSocket::from_std(socket).unwrap()
            };
            ready.send(socket).unwrap();
            let _ = keep_alive.blocking_recv();
        });
        let socket = socket.await.unwrap();
        let addr = socket.local_addr().unwrap();
        {
            let mut send = std::pin::pin!(socket.send_to(b"probe", addr));
            assert!(futures_util::poll!(&mut send).is_pending());
        }
        let stop = CancellationToken::new();
        let (udp, mut released) = HeldUdp::new(socket);
        let socket = Arc::new(PortSocket {
            udp,
            stop: stop.clone(),
        });
        let holder = Arc::downgrade(&socket);
        let (events, _app) = mpsc::channel(1);
        let (_out, out) = mpsc::channel(1);
        let (peer, inbound) = mpsc::channel(1);
        peer.try_send(Inbound {
            meta: Meta::Session {
                kind: meta::CLOSE_REQUEST,
                id: 1,
                seq: 0,
                status: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            payload: Vec::new(),
        })
        .unwrap_or_else(|_| panic!("close request should fit"));
        let role = ServerUdpRole {
            socket: holder.clone(),
            bound_v6: false,
            peer: addr,
            datagrams: datagrams(),
            table: Default::default(),
            die: stop.clone(),
            client_low_entropy: false,
            tasks: Tasks::current(Default::default(), Default::default()),
        };
        let session = Session::new(role, 1, events, inbound);
        session.run(out).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while holder.strong_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("detached close reply did not hold the socket");
        drop(socket);
        assert!(futures_util::poll!(&mut released).is_pending());
        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), released)
            .await
            .expect("port stop leaked the pending detached close reply");
        std::net::UdpSocket::bind(addr).unwrap();
        drop(finish);
        reactor.await.unwrap();
    }
}
