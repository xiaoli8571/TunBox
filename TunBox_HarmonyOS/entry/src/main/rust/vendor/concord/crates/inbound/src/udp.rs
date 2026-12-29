use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::addr::unmap_socket;
use concord_common::packet::SendFuture;
use concord_common::serve::{DatagramSeal, DatagramService, HeldUdp};
use concord_common::waiters::{Ticket, Waiters, send_future};
use concord_common::{Address, InboundInfo, InboundKind, PacketBuf, UdpFlow, UdpPayload, UdpReply};
use tokio::task::coop::consume_budget;
use tokio_util::sync::CancellationToken;

use crate::accept::next_backoff;
use crate::ctx::{ListenCtx, Slot};
use crate::listener::Service;

pub(crate) const DRAIN_BATCH: usize = 64;

pub(crate) fn poll_try_send(
    res: io::Result<usize>,
    on_block: impl FnOnce(),
) -> Poll<io::Result<()>> {
    match res {
        Ok(_) => Poll::Ready(Ok(())),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            on_block();
            Poll::Pending
        }
        Err(err) => Poll::Ready(Err(err)),
    }
}

/// The one UDP socket of a listener. Many flows write back through it, and a
/// tokio socket keeps only the latest waker per direction, so a send that would
/// block parks its waker here and a single task wakes them all.
pub(crate) struct UdpOut {
    socket: HeldUdp,
    v6: bool,
    waiters: Waiters,
    tasks: Tasks,
}

impl UdpOut {
    pub(crate) fn new(socket: HeldUdp, tasks: Tasks) -> Arc<Self> {
        let v6 = socket
            .socket()
            .local_addr()
            .is_ok_and(|addr| addr.is_ipv6());
        Arc::new(UdpOut {
            socket,
            v6,
            waiters: Waiters::default(),
            tasks,
        })
    }

    fn poll_send(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        data: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let target = match (self.v6, target) {
            (true, SocketAddr::V4(v4)) => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            (_, target) => target,
        };
        poll_try_send(self.socket.socket().try_send_to(data, target), || {
            self.park(ticket, cx.waker());
        })
    }

    fn park(self: &Arc<Self>, ticket: Option<&mut Ticket>, waker: &Waker) {
        if self.waiters.register(ticket, waker) {
            let out = self.clone();
            self.tasks.spawn(async move {
                let _ = out.socket.socket().writable().await;
                out.waiters.wake_all();
            });
        }
    }
}

impl Drop for UdpOut {
    fn drop(&mut self) {
        self.waiters.wake_all();
    }
}

/// A tunnel answers with the payload as it is.
struct RawReply {
    out: Weak<UdpOut>,
    client: SocketAddr,
}

impl RawReply {
    fn poll_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        let Some(out) = self.out.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        out.poll_send(cx, ticket, payload, self.client)
    }
}

impl UdpReply for RawReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        _from: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_with(cx, None, payload)
    }

    fn write_back<'a>(&'a self, payload: &'a [u8], _from: &'a Address) -> SendFuture<'a> {
        send_future(move |cx, ticket| self.poll_with(cx, ticket, payload))
    }
}

struct SealedReply {
    out: Weak<UdpOut>,
    client: SocketAddr,
    seal: Arc<dyn DatagramSeal>,
}

impl SealedReply {
    fn poll_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let Some(out) = self.out.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        match self.seal.seal(payload, from) {
            Ok(packet) => out.poll_send(cx, ticket, packet.as_slice(), self.client),
            Err(err) => Poll::Ready(Err(err)),
        }
    }
}

impl UdpReply for SealedReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_with(cx, None, payload, from)
    }

    fn write_back<'a>(&'a self, payload: &'a [u8], from: &'a Address) -> SendFuture<'a> {
        send_future(move |cx, ticket| self.poll_with(cx, ticket, payload, from))
    }
}

pub(crate) async fn run(slot: Arc<Slot>, out: Arc<UdpOut>, cancel: CancellationToken) {
    let socket = out.socket.socket();
    let local = socket.local_addr().ok();
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            ready = socket.readable() => {
                if ready.is_err() {
                    delay = next_backoff(delay);
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
        }
        for _ in 0..DRAIN_BATCH {
            // Readiness and a `try_` receive take none of tokio's budget, so a socket that
            // keeps reporting ready would hold the worker and any task woken into its slot.
            consume_budget().await;
            let mut packet = PacketBuf::take();
            match socket.try_recv_from(packet.spare_mut()) {
                Ok((len, from)) => {
                    packet.advance(len);
                    dispatch(&slot, &out, local, packet, from);
                    delay = Duration::ZERO;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    delay = next_backoff(delay);
                    tokio::time::sleep(delay).await;
                    break;
                }
            }
        }
    }
}

fn dispatch(
    slot: &Slot,
    out: &Arc<UdpOut>,
    local: Option<SocketAddr>,
    packet: PacketBuf,
    from: SocketAddr,
) {
    let live = slot.load();
    let ctx = &live.udp;
    match &*live.service {
        Service::Tunnel { target, .. } => {
            let reply: Arc<dyn UdpReply> = Arc::new(RawReply {
                out: Arc::downgrade(out),
                client: from,
            });
            let dst = target.clone();
            let inbound = ctx.inbound(InboundKind::Tunnel, local, None);
            deliver(ctx, &inbound, from, 0, dst, packet, &reply);
        }
        Service::Protocol(protocol) => {
            if let Some(service) = protocol.datagram() {
                opened(
                    ctx,
                    protocol.kind,
                    service.as_ref(),
                    out,
                    local,
                    packet,
                    from,
                );
            }
        }
        _ => {}
    }
}

fn opened(
    ctx: &ListenCtx,
    kind: InboundKind,
    service: &dyn DatagramService,
    out: &Arc<UdpOut>,
    local: Option<SocketAddr>,
    mut packet: PacketBuf,
    from: SocketAddr,
) {
    let Some(opened) = service.open(&mut packet, from) else {
        return;
    };
    let reply: Arc<dyn UdpReply> = Arc::new(SealedReply {
        out: Arc::downgrade(out),
        client: from,
        seal: opened.seal,
    });
    let inbound = ctx.inbound(kind, local, opened.user);
    deliver(ctx, &inbound, from, opened.conn, opened.dst, packet, &reply);
}

fn deliver(
    ctx: &ListenCtx,
    inbound: &InboundInfo,
    from: SocketAddr,
    conn: u64,
    dst: Address,
    packet: PacketBuf,
    reply: &Arc<dyn UdpReply>,
) {
    let flow = UdpFlow {
        inbound,
        src: unmap_socket(from),
        conn,
        dst,
        dscp: 0,
    };
    ctx.snapshot
        .handler
        .handle_udp(flow, UdpPayload::Owned(packet), reply);
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test sockets bind loopback directly"
)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use concord_common::sync::lock;
    use tokio::net::UdpSocket;

    use super::*;

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn out() -> Arc<UdpOut> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        UdpOut::new(
            HeldUdp::new(socket).0,
            Tasks::current(Default::default(), Default::default()),
        )
    }

    #[tokio::test]
    async fn stopping_wakes_parked_udp_writers_and_releases_the_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (socket, mut released) = HeldUdp::new(socket);
        let stop = CancellationToken::new();
        let out = UdpOut::new(socket, Tasks::current(Default::default(), stop.clone()));
        let woken = Arc::new(Counter::default());
        out.park(None, &Waker::from(woken.clone()));
        drop(out);
        assert!(futures_util::poll!(&mut released).is_pending());
        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), released)
            .await
            .unwrap();
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);
        std::net::UdpSocket::bind(addr).unwrap();
    }

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl concord_common::FlowHandler for Count {
        fn handle_tcp(&self, _meta: concord_common::FlowMeta, _stream: concord_common::BoxStream) {}

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_socket_that_stays_readable_lets_other_tasks_run() {
        const QUEUED: usize = 1000;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket2::SockRef::from(&socket)
            .set_recv_buffer_size(8 << 20)
            .unwrap();
        let listen = socket.local_addr().unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let datagram = [0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 0xab];
        for _ in 0..QUEUED {
            client.send_to(&datagram, listen).unwrap();
        }

        let count = Arc::new(Count::default());
        let policy = Arc::new(crate::spec::Policy::from_spec(
            &crate::spec::ListenSpec::default(),
        ));
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler: count.clone(),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("test"),
            special: None,
        });
        let slot = Arc::new(Slot::new(
            Arc::new(crate::ctx::Live {
                tcp: ctx.clone(),
                udp: ctx,
                auth: crate::ctx::Auth::Open,
                service: Arc::new(Service::Tunnel {
                    tcp: false,
                    udp: true,
                    target: Address::new("127.0.0.1", 53),
                }),
                mark: 0,
                assoc_gate: crate::socks_udp::AssocGate::default(),
                cx: Arc::new(concord_common::serve::InboundCx {
                    name: Arc::from("test"),
                    special: None,
                    handler: snapshot.handler.clone(),
                    tasks: Tasks::current(Default::default(), Default::default()),
                }),
            }),
            tokio_util::sync::CancellationToken::new(),
        ));
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(
            slot,
            UdpOut::new(
                HeldUdp::new(socket).0,
                Tasks::current(Default::default(), Default::default()),
            ),
            cancel.clone(),
        ));

        let mut seen = 0;
        for _ in 0..10_000 {
            tokio::task::yield_now().await;
            seen = count.0.load(Ordering::SeqCst);
            if seen > 0 {
                break;
            }
        }
        cancel.cancel();
        task.await.unwrap();
        assert!(seen > 0, "the listener never received");
        assert!(
            seen < QUEUED / 2,
            "the listener took {seen} of {QUEUED} queued datagrams in one poll"
        );
    }

    struct Plain;

    impl DatagramSeal for Plain {
        fn seal(&self, payload: &[u8], _from: &Address) -> io::Result<PacketBuf> {
            Ok(PacketBuf::from_slice(payload))
        }
    }

    #[tokio::test]
    async fn a_dropped_write_back_withdraws_its_waiter() {
        let out = out().await;
        let socket = out.socket.socket();
        socket.writable().await.unwrap();
        let _ = socket.try_io(tokio::io::Interest::WRITABLE, || {
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
        let client: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let from = Address::Socket(client);
        let raw = RawReply {
            out: Arc::downgrade(&out),
            client,
        };
        let sealed = SealedReply {
            out: Arc::downgrade(&out),
            client,
            seal: Arc::new(Plain),
        };
        for reply in [&raw as &dyn UdpReply, &sealed] {
            let waiter = Arc::new(Counter::default());
            let waker = Waker::from(waiter.clone());
            let mut write = reply.write_back(b"reply", &from);
            let polled = write.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
            assert!(Arc::strong_count(&waiter) > 2);
            drop((write, waker));
            assert_eq!(Arc::strong_count(&waiter), 1);
        }
    }

    #[tokio::test]
    async fn every_parked_sender_is_woken_once_the_socket_is_writable() {
        let out = out().await;
        let (first, second) = (Arc::new(Counter::default()), Arc::new(Counter::default()));
        let (first_waker, second_waker) = (Waker::from(first.clone()), Waker::from(second.clone()));
        out.park(None, &first_waker);
        out.park(None, &first_waker);
        out.park(None, &second_waker);
        for _ in 0..100 {
            if first.0.load(Ordering::SeqCst) > 0 && second.0.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(first.0.load(Ordering::SeqCst), 1);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
        assert!(!out.waiters.awaited());
    }

    #[tokio::test]
    async fn a_sender_that_parks_again_after_a_wake_is_woken_again() {
        let out = out().await;
        let counter = Arc::new(Counter::default());
        let waker = Waker::from(counter.clone());
        for round in 1..=2 {
            out.park(None, &waker);
            for _ in 0..100 {
                if counter.0.load(Ordering::SeqCst) >= round {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(counter.0.load(Ordering::SeqCst), round);
        }
    }

    #[tokio::test]
    async fn ordinary_udp_future_drop_does_not_cancel_shared_tcp_accept_token() {
        struct NotifyUdp(tokio::sync::Notify);

        impl concord_common::FlowHandler for NotifyUdp {
            fn handle_tcp(
                &self,
                _meta: concord_common::FlowMeta,
                _stream: concord_common::BoxStream,
            ) {
            }

            fn handle_udp(
                &self,
                _flow: UdpFlow<'_>,
                _payload: UdpPayload<'_>,
                _reply: &Arc<dyn UdpReply>,
            ) {
                self.0.notify_one();
            }
        }

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).await.unwrap();

        let notify_udp = Arc::new(NotifyUdp(tokio::sync::Notify::new()));
        let policy = Arc::new(crate::spec::Policy::from_spec(
            &crate::spec::ListenSpec::default(),
        ));
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler: notify_udp.clone(),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("test"),
            special: None,
        });
        let slot = Arc::new(Slot::new(
            Arc::new(crate::ctx::Live {
                tcp: ctx.clone(),
                udp: ctx,
                auth: crate::ctx::Auth::Open,
                service: Arc::new(Service::Tunnel {
                    tcp: true,
                    udp: true,
                    target: Address::new("127.0.0.1", 53),
                }),
                mark: 0,
                assoc_gate: crate::socks_udp::AssocGate::default(),
                cx: Arc::new(concord_common::serve::InboundCx {
                    name: Arc::from("test"),
                    special: None,
                    handler: snapshot.handler.clone(),
                    tasks: Tasks::current(Default::default(), Default::default()),
                }),
            }),
            tokio_util::sync::CancellationToken::new(),
        ));

        let cancel = CancellationToken::new();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let accepted_tx = Arc::new(Mutex::new(Some(accepted_tx)));
        let tcp_task = tokio::spawn(crate::accept::accept_loop(tcp, cancel.clone(), {
            let accepted_tx = accepted_tx.clone();
            move |_stream, _peer| {
                if let Some(tx) = lock(&accepted_tx).take() {
                    let _ = tx.send(());
                }
            }
        }));
        let udp_task = tokio::spawn(run(
            slot,
            UdpOut::new(
                HeldUdp::new(udp).0,
                Tasks::current(Default::default(), Default::default()),
            ),
            cancel.clone(),
        ));

        // Prove udp::run is actively running via an actual handle_udp callback before aborting it.
        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let notified = notify_udp.0.notified();
        udp_client.send_to(b"ping", addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("ordinary UDP listener did not process probe datagram");

        udp_task.abort();
        let _ = udp_task.await;
        assert!(
            !cancel.is_cancelled(),
            "dropping ordinary UDP future must not cancel the shared TCP accept token"
        );

        let _conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("TCP accept loop stopped after ordinary UDP task exited")
            .unwrap();

        cancel.cancel();
        tcp_task.await.unwrap();
    }
}
