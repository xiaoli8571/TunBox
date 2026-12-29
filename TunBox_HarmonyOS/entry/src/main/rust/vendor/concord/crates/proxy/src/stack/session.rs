use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use concord_common::error::context;
use concord_common::packet::{UdpIp, UdpTarget};
use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession};

use super::UdpPort;

type Lookup<R> = Pin<Box<dyn Future<Output = io::Result<R>> + Send>>;

struct Resolving<R> {
    host: String,
    lookup: Lookup<R>,
}

/// What a tunnel over the userspace stack lends each UDP session it carries.
pub trait SessionTunnel<R = IpAddr>: Send + Sync + 'static {
    fn resolve(&self, host: String) -> impl Future<Output = io::Result<R>> + Send + 'static;

    fn usable(&self) -> bool;

    fn socket_target(&self, addr: SocketAddr) -> UdpTarget {
        addr.into()
    }

    fn admit_udp(&self, target: UdpTarget) -> io::Result<UdpTarget> {
        Ok(target)
    }
}

/// UDP through the tunnel. A destination given by name is resolved once per name,
/// the way Go resolves it before it hands the packet to the tunnel.
pub struct StackSession<T, R = IpAddr> {
    port: UdpPort,
    tunnel: T,
    names: Mutex<HashMap<String, R>>,
    pending: Mutex<Option<Resolving<R>>>,
    closed: AtomicBool,
}

impl<T: SessionTunnel<R>, R: Copy> StackSession<T, R> {
    pub fn new(port: UdpPort, tunnel: T) -> Self {
        StackSession {
            port,
            tunnel,
            names: Mutex::new(HashMap::new()),
            pending: Mutex::new(None),
            closed: AtomicBool::new(false),
        }
    }

    pub async fn seed(&self, host: &str) -> io::Result<()> {
        let resolved = self
            .tunnel
            .resolve(host.to_string())
            .await
            .map_err(|err| context(err, "can't resolve ip"))?;
        self.seed_resolved(host, resolved);
        Ok(())
    }

    pub fn seed_resolved(&self, host: &str, resolved: R) {
        lock(&self.names).insert(host.to_string(), resolved);
    }

    fn poll_resolved(&self, cx: &mut Context<'_>, host: &str) -> Poll<io::Result<R>> {
        if let Some(resolved) = lock(&self.names).get(host) {
            return Poll::Ready(Ok(*resolved));
        }
        let mut pending = lock(&self.pending);
        if pending.as_ref().is_none_or(|current| current.host != host) {
            *pending = Some(Resolving {
                host: host.to_string(),
                lookup: Box::pin(self.tunnel.resolve(host.to_string())),
            });
        }
        let Some(current) = pending.as_mut() else {
            return Poll::Pending;
        };
        let result = ready!(current.lookup.as_mut().poll(cx));
        *pending = None;
        let resolved = result?;
        self.seed_resolved(host, resolved);
        Poll::Ready(Ok(resolved))
    }

    fn broken(&self) -> bool {
        self.closed.load(Ordering::Relaxed) || !self.tunnel.usable()
    }
}

impl<T: SessionTunnel<R>, R: Copy + Send + Into<UdpIp>> StackSession<T, R> {
    fn poll_aim(&self, cx: &mut Context<'_>, dst: &Address) -> Poll<io::Result<UdpTarget>> {
        let target = match dst {
            Address::Socket(addr) => self.tunnel.socket_target(*addr),
            Address::Domain(host, port) => {
                if self.broken() {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                let UdpTarget { addr, exit } = ready!(self.poll_resolved(cx, host))?.into();
                let addr = SocketAddr::new(addr, *port);
                UdpTarget { addr, exit }
            }
        };
        Poll::Ready(Ok(target))
    }

    fn poll_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &PacketBuf,
        target: UdpTarget,
    ) -> Poll<io::Result<()>> {
        if self.broken() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.tunnel.admit_udp(target)?;
        self.port
            .poll_send_with(cx, ticket, pkt.as_slice(), target.addr)
    }
}

impl<T: SessionTunnel<R>, R: Copy + Send + Into<UdpIp>> PacketSession for StackSession<T, R> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        let target = ready!(self.poll_aim(cx, dst))?;
        self.poll_with(cx, ticket, pkt, target)
    }

    fn admit_udp(&self, target: UdpTarget) -> io::Result<UdpTarget> {
        self.tunnel.admit_udp(target)
    }

    fn poll_target_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        target: UdpTarget,
    ) -> Poll<io::Result<()>> {
        self.poll_with(cx, ticket, pkt, target)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.broken() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let (n, from) = ready!(self.port.poll_recv_from(cx, buf.spare_mut()))?;
        buf.advance(n);
        Poll::Ready(Ok(Address::from(from)))
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.port.close();
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "tests drive a loopback stack and assert on fixed shapes"
    )]

    use std::future::poll_fn;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::task::Waker;
    use std::time::Duration;

    use gotatun::packet::PacketBufPool;
    use gotatun::tun::{IpRecv, IpSend};
    use tokio::sync::Notify;
    use tokio::time::timeout;

    use super::super::{Stack, StackConfig};
    use super::*;
    use concord_common::PacketSessionExt as _;

    const ADDR: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
    const ECHO: u16 = 7001;
    const NAME: &str = "echo.test";

    #[derive(Default)]
    struct Probe {
        lookups: AtomicUsize,
        unusable: AtomicBool,
        gate: Option<Notify>,
    }

    struct Fake(Arc<Probe>);

    impl SessionTunnel for Fake {
        fn resolve(
            &self,
            _host: String,
        ) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
            self.0.lookups.fetch_add(1, Ordering::Relaxed);
            let probe = self.0.clone();
            async move {
                if let Some(gate) = &probe.gate {
                    gate.notified().await;
                }
                Ok(IpAddr::V4(ADDR))
            }
        }

        fn usable(&self) -> bool {
            !self.0.unusable.load(Ordering::Relaxed)
        }
    }

    /// A stack whose outgoing packets come straight back in, with a UDP echo on its own address.
    fn looped() -> Arc<Stack> {
        let wired = Stack::start_within(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1400,
                gso: false,
            },
            None,
            &crate::testing::test_tasks(),
        );
        wired.stack.serve_udp(ECHO, |data| Some(data.to_vec()));
        let (mut send, mut recv) = (wired.send, wired.recv);
        tokio::spawn(async move {
            let mut pool = PacketBufPool::new(0);
            while let Ok(packets) = recv.recv(&mut pool).await {
                let packets: Vec<_> = packets.collect();
                for packet in packets {
                    if send.send(packet).await.is_err() {
                        return;
                    }
                }
            }
        });
        wired.stack
    }

    fn session(stack: &Arc<Stack>, probe: &Arc<Probe>) -> StackSession<Fake> {
        StackSession::new(stack.bind_udp().unwrap(), Fake(probe.clone()))
    }

    async fn send<T: SessionTunnel>(
        session: &StackSession<T>,
        data: &[u8],
        dst: &Address,
    ) -> io::Result<()> {
        let mut pkt = PacketBuf::from_slice(data);
        poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt, dst)).await
    }

    async fn recv<T: SessionTunnel>(session: &StackSession<T>) -> io::Result<(Vec<u8>, Address)> {
        let mut buf = PacketBuf::take();
        let from = timeout(
            Duration::from_secs(5),
            poll_fn(|cx| session.poll_recv(cx, &mut buf)),
        )
        .await
        .unwrap()?;
        Ok((buf.as_slice().to_vec(), from))
    }

    fn echo() -> SocketAddr {
        SocketAddr::new(ADDR.into(), ECHO)
    }

    fn undriven() -> super::super::Wired {
        Stack::start_within(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1400,
                gso: false,
            },
            None,
            &crate::testing::test_tasks(),
        )
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter() {
        let wired = undriven();
        let session = session(&wired.stack, &Arc::default());
        crate::testing::assert_a_dropped_send_withdraws(&session, &Address::Socket(echo()));
    }

    #[tokio::test]
    async fn a_send_waiting_for_room_fails_when_the_driver_stops() {
        struct Woken(AtomicBool);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let wired = undriven();
        let session = session(&wired.stack, &Arc::default());
        let dst = Address::Socket(echo());
        let noop = &mut Context::from_waker(Waker::noop());
        let full = (0..4096).any(|_| {
            let mut pkt = PacketBuf::from_slice(&[0; 1024]);
            session
                .poll_send_with(noop, None, &mut pkt, &dst)
                .is_pending()
        });
        assert!(full);
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(woken.clone());
        let cx = &mut Context::from_waker(&waker);
        let mut pkt = PacketBuf::from_slice(b"waits");
        let mut send = session.send(&mut pkt, &dst);
        assert!(send.as_mut().poll(cx).is_pending());
        wired.driver.stop();
        wired.driver.wait_exited().await;
        assert!(
            woken.0.load(Ordering::Relaxed),
            "the waiting send was not woken"
        );
        let Poll::Ready(Err(err)) = send.as_mut().poll(cx) else {
            panic!("the send waits on a stopped driver");
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn a_waker_that_polls_again_is_held_once() {
        struct Unwoken;
        #[allow(
            clippy::manual_noop_waker,
            reason = "the test counts who holds the waker"
        )]
        impl std::task::Wake for Unwoken {
            fn wake(self: Arc<Self>) {}
        }

        let wired = undriven();
        let port = wired.stack.bind_udp().unwrap();
        let noop = &mut Context::from_waker(Waker::noop());
        let full = (0..4096).any(|_| {
            port.poll_send_with(noop, None, &[0; 1024], echo())
                .is_pending()
        });
        assert!(full);
        let waiter = Arc::new(Unwoken);
        let waker = Waker::from(waiter.clone());
        for _ in 0..3 {
            let polled =
                port.poll_send_with(&mut Context::from_waker(&waker), None, b"waits", echo());
            assert!(polled.is_pending());
        }
        assert_eq!(Arc::strong_count(&waiter), 3);
    }

    #[tokio::test]
    async fn a_socket_address_goes_out_without_a_lookup() {
        let stack = looped();
        let probe = Arc::new(Probe::default());
        let session = session(&stack, &probe);
        send(&session, b"ping", &Address::Socket(echo()))
            .await
            .unwrap();
        let (data, from) = recv(&session).await.unwrap();
        assert_eq!(data, b"ping");
        assert_eq!(from, Address::Socket(echo()));
        assert_eq!(probe.lookups.load(Ordering::Relaxed), 0);
    }

    struct Rejected;

    impl SessionTunnel for Rejected {
        fn resolve(
            &self,
            _host: String,
        ) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
            std::future::ready(Err(
                concord_common::CoreError::Rejected("REJECT".into()).into()
            ))
        }

        fn usable(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_seed_that_fails_keeps_what_the_lookup_decided() {
        let stack = looped();
        let session = StackSession::new(stack.bind_udp().unwrap(), Rejected);
        let err = session.seed(NAME).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "can't resolve ip: connection rejected by REJECT"
        );
        assert!(matches!(
            concord_common::CoreError::find(&err),
            Some(concord_common::CoreError::Rejected(_))
        ));
        assert!(!concord_common::is_refused(&err), "{err}");
    }

    #[tokio::test]
    async fn a_name_is_resolved_once_and_kept() {
        let stack = looped();
        let probe = Arc::new(Probe::default());
        let session = session(&stack, &probe);
        session.seed(NAME).await.unwrap();
        let dst = Address::Domain(NAME.into(), ECHO);
        for round in 0..3u8 {
            send(&session, &[round], &dst).await.unwrap();
            let (data, from) = recv(&session).await.unwrap();
            assert_eq!(data, [round]);
            assert_eq!(from, Address::Socket(echo()));
        }
        assert_eq!(probe.lookups.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn sends_waiting_on_one_name_share_its_lookup() {
        let stack = looped();
        let probe = Arc::new(Probe {
            gate: Some(Notify::new()),
            ..Probe::default()
        });
        let session = session(&stack, &probe);
        let dst = Address::Domain(NAME.into(), ECHO);
        let mut cx = Context::from_waker(Waker::noop());
        let mut pkt = PacketBuf::from_slice(b"held");
        assert!(
            session
                .poll_send_with(&mut cx, None, &mut pkt, &dst)
                .is_pending()
        );
        assert!(
            session
                .poll_send_with(&mut cx, None, &mut pkt, &dst)
                .is_pending()
        );
        assert_eq!(probe.lookups.load(Ordering::Relaxed), 1);
        probe.gate.as_ref().unwrap().notify_one();
        send(&session, b"held", &dst).await.unwrap();
        assert_eq!(recv(&session).await.unwrap().0, b"held");
        assert_eq!(probe.lookups.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_closed_session_refuses_both_ways() {
        let stack = looped();
        let probe = Arc::new(Probe::default());
        let session = session(&stack, &probe);
        session.close();
        let err = send(&session, b"x", &Address::Socket(echo()))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let err = recv(&session).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn closing_a_session_wakes_a_parked_receive() {
        let stack = looped();
        let probe = Arc::new(Probe::default());
        let session = Arc::new(session(&stack, &probe));
        let parked = tokio::spawn({
            let session = session.clone();
            async move {
                let mut buf = PacketBuf::take();
                poll_fn(|cx| session.poll_recv(cx, &mut buf)).await
            }
        });
        tokio::task::yield_now().await;
        assert!(!parked.is_finished());
        session.close();
        let err = timeout(Duration::from_secs(5), parked)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn a_stopped_stack_wakes_a_parked_receive() {
        let wired = Stack::start_within(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1400,
                gso: false,
            },
            None,
            &crate::testing::test_tasks(),
        );
        let probe = Arc::new(Probe::default());
        let session = Arc::new(session(&wired.stack, &probe));
        let parked = tokio::spawn({
            let session = session.clone();
            async move {
                let mut buf = PacketBuf::take();
                poll_fn(|cx| session.poll_recv(cx, &mut buf)).await
            }
        });
        tokio::task::yield_now().await;
        assert!(!parked.is_finished());
        probe.unusable.store(true, Ordering::Relaxed);
        wired.driver.stop();
        let err = timeout(Duration::from_secs(5), parked)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn an_unusable_tunnel_breaks_the_session() {
        let stack = looped();
        let probe = Arc::new(Probe::default());
        let session = session(&stack, &probe);
        probe.unusable.store(true, Ordering::Relaxed);
        let err = send(&session, b"x", &Address::Socket(echo()))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let err = recv(&session).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
