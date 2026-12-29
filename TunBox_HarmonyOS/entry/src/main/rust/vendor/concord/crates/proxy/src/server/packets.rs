use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::serve::InboundCx;
use concord_common::waiters::Ticket;
use concord_common::{
    Address, BoxStream, InboundInfo, PacketBuf, PacketSession, PacketSessionExt, SendFuture,
    UdpFlow, UdpPayload, UdpReply,
};
use concord_quic::Inbox;
use tokio::time::Sleep;

use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::quic::InboxSlot;
use crate::util::lock;

/// How long a QUIC UDP session lasts without a datagram either way: sing-quic's `udpTimeout`
/// (`hysteria2/service_packet.go:52`, `tuic/service_packet.go:70`) as mihomo sets it
/// (`listener/sing/sing.go:32`).
pub(super) const UDP_IDLE: Duration = Duration::from_secs(300);

/// Shared handle to an [`IdleSession`] timer so an async writer can renew on write completion.
#[derive(Clone)]
pub(super) struct IdleTimer(Arc<Mutex<Pin<Box<Sleep>>>>);

impl IdleTimer {
    fn new() -> Self {
        IdleTimer(Arc::new(Mutex::new(Box::pin(tokio::time::sleep(UDP_IDLE)))))
    }

    pub(super) fn touch(&self) {
        lock(&self.0)
            .as_mut()
            .reset(tokio::time::Instant::now() + UDP_IDLE);
    }
}

/// Sends replies for one server-side QUIC UDP session (Hysteria2 or TUIC).
pub(super) trait UdpSender: Send + Sync {
    /// As [`PacketSession::poll_send_with`].
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>>;

    fn headroom(&self) -> usize {
        0
    }

    fn close(&self) {}
}

/// A server-side QUIC UDP session backed by [`Inbox`] that expires after [`UDP_IDLE`].
pub(super) struct IdleSession<S> {
    sender: S,
    inbox: InboxSlot,
    idle: IdleTimer,
}

impl<S: UdpSender> IdleSession<S> {
    pub(super) fn new(inbox: Inbox, build: impl FnOnce(IdleTimer) -> S) -> Self {
        let idle = IdleTimer::new();
        let sender = build(idle.clone());
        IdleSession {
            sender,
            inbox: InboxSlot::new(inbox),
            idle,
        }
    }
}

impl<S: UdpSender> PacketSession for IdleSession<S> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.inbox.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.sender.poll_send_with(cx, ticket, pkt, dst)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        match self.inbox.poll_recv(cx, buf) {
            Poll::Ready(Ok(from)) => {
                self.idle.touch();
                return Poll::Ready(Ok(from));
            }
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {}
        }
        ready!(lock(&self.idle.0).as_mut().poll(cx));
        self.close();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }

    fn headroom(&self) -> usize {
        self.sender.headroom()
    }

    fn close(&self) {
        if self.inbox.close() {
            self.sender.close();
        }
    }
}

/// The datagrams a client sends over one stream, each handed on as a UDP flow whose
/// replies go back over the same stream. Ends when the stream does.
pub(super) async fn serve<E: Encoder, D: Decoder>(
    stream: BoxStream,
    encoder: E,
    decoder: D,
    remote: Address,
    inbound: InboundInfo,
    src: SocketAddr,
    cx: Arc<InboundCx>,
) {
    let session = Arc::new(StreamSession::new(
        stream, encoder, decoder, remote, &cx.tasks,
    ));
    serve_session(session, inbound.over_tcp(), src, cx).await;
}

/// The same for a protocol whose stream is already a packet session.
pub(super) async fn serve_session(
    session: Arc<dyn PacketSession>,
    inbound: InboundInfo,
    src: SocketAddr,
    cx: Arc<InboundCx>,
) {
    let reply: Arc<dyn UdpReply> = Arc::new(SessionReply {
        session: session.clone(),
    });
    let conn = concord_common::next_conn();
    loop {
        let mut packet = PacketBuf::take();
        let dst = match poll_fn(|poll| session.poll_recv(poll, &mut packet)).await {
            Ok(dst) => dst,
            Err(_) => break,
        };
        let flow = UdpFlow {
            inbound: &inbound,
            src,
            conn,
            dst,
            dscp: 0,
        };
        cx.handler
            .handle_udp(flow, UdpPayload::Owned(packet), &reply);
    }
    session.close();
}

struct SessionReply {
    session: Arc<dyn PacketSession>,
}

impl UdpReply for SessionReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let mut packet = PacketBuf::with_headroom(self.session.headroom());
        packet.extend_from_slice(payload);
        self.session.poll_send_with(cx, None, &mut packet, from)
    }

    fn write_back<'a>(&'a self, payload: &'a [u8], from: &'a Address) -> SendFuture<'a> {
        let mut packet = PacketBuf::with_headroom(self.session.headroom());
        packet.extend_from_slice(payload);
        Box::pin(async move { self.session.send(&mut packet, from).await })
    }
}

/// `[2-byte length][payload]` to the destination the request named, as a VLESS UDP
/// request without packet addresses frames its datagrams.
pub(super) struct LengthFrames;

impl Encoder for LengthFrames {
    fn headroom(&self) -> usize {
        2
    }

    fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
        let len = u16::try_from(pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too long"))?;
        pkt.prepend(2).copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Decoder for LengthFrames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if input.len() < 2 + len {
            return Ok(Decoded::NeedMore);
        }
        Ok(Decoded::Packet {
            addr: None,
            payload: 2..2 + len,
            consumed: 2 + len,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "unit tests")]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Waker;

    use bytes::Bytes;
    use concord_quic::{Fragment, Sessions};

    use super::*;

    struct MockSender {
        fail: bool,
        closed: AtomicBool,
        idle: IdleTimer,
    }

    impl MockSender {
        fn failing(idle: IdleTimer) -> Self {
            MockSender {
                fail: true,
                closed: AtomicBool::new(false),
                idle,
            }
        }

        fn succeeding(idle: IdleTimer) -> Self {
            MockSender {
                fail: false,
                closed: AtomicBool::new(false),
                idle,
            }
        }
    }

    impl UdpSender for MockSender {
        fn poll_send_with(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut Ticket>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if self.fail {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::WouldBlock)))
            } else {
                self.idle.touch();
                Poll::Ready(Ok(()))
            }
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    fn send_once<S: UdpSender>(session: &IdleSession<S>) -> io::Result<()> {
        let mut pkt = PacketBuf::from_slice(b"reply");
        let dst = Address::new("1.1.1.1", 53);
        let mut cx = Context::from_waker(Waker::noop());
        match session.poll_send_with(&mut cx, None, &mut pkt, &dst) {
            Poll::Ready(res) => res,
            Poll::Pending => panic!("IdleSession::poll_send is always Ready"),
        }
    }

    async fn poll_once<F: Future>(fut: &mut Pin<&mut F>) -> Option<F::Output> {
        poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(out) => Poll::Ready(Some(out)),
            Poll::Pending => Poll::Ready(None),
        })
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn failed_send_does_not_extend_idle_timeout() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(1)).unwrap();
        let session = IdleSession::new(inbox, MockSender::failing);

        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        assert!(poll_once(&mut recv).await.is_none());

        tokio::time::advance(Duration::from_secs(200)).await;
        assert_eq!(
            send_once(&session).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        tokio::time::advance(UDP_IDLE - Duration::from_secs(200)).await;
        let ended = poll_once(&mut recv)
            .await
            .expect("failed send extended idle deadline");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(session.sender.closed.load(Ordering::Acquire));
        assert!(
            sessions
                .register(|taken| (!taken(1)).then_some(1))
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn first_activity_without_read_or_write_expires_at_udp_idle() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(2)).unwrap();
        // Deliver only 1 of 2 fragments so inbox stays empty.
        sessions.deliver(
            2,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some(Address::new("1.1.1.1", 53)),
                data: Bytes::from_static(b"part"),
            },
            Some,
        );
        let session = IdleSession::new(inbox, MockSender::succeeding);

        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        assert!(poll_once(&mut recv).await.is_none());

        tokio::time::advance(UDP_IDLE - Duration::from_secs(1)).await;
        assert!(
            poll_once(&mut recv).await.is_none(),
            "session expired before UDP_IDLE"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        let ended = poll_once(&mut recv)
            .await
            .expect("first-activity session did not expire at UDP_IDLE");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(session.sender.closed.load(Ordering::Acquire));
        assert!(
            sessions
                .register(|taken| (!taken(2)).then_some(2))
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn download_only_session_stays_alive_across_writes_and_expires_after_last_write() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(3)).unwrap();
        sessions.deliver(
            3,
            Fragment {
                packet: 1,
                index: 0,
                total: 1,
                addr: Some(Address::new("1.1.1.1", 53)),
                data: Bytes::from_static(b"req"),
            },
            Some,
        );
        let session = IdleSession::new(inbox, MockSender::succeeding);

        let mut first_buf = PacketBuf::take();
        let first_dst = poll_fn(|cx| session.poll_recv(cx, &mut first_buf))
            .await
            .unwrap();
        assert_eq!(first_dst, Address::new("1.1.1.1", 53));

        // Park poll_recv with no further uplink reads; only downlink sends occur.
        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        assert!(poll_once(&mut recv).await.is_none());

        tokio::time::advance(Duration::from_secs(200)).await;
        send_once(&session).unwrap();

        // Past the initial 300 s deadline: must remain alive because of the t=200 s write.
        tokio::time::advance(Duration::from_secs(150)).await;
        assert!(
            poll_once(&mut recv).await.is_none(),
            "download-only session expired too early"
        );

        // Second successful write at t=400 s extends deadline to t=700 s.
        tokio::time::advance(Duration::from_secs(50)).await;
        send_once(&session).unwrap();

        tokio::time::advance(UDP_IDLE - Duration::from_secs(1)).await;
        assert!(
            poll_once(&mut recv).await.is_none(),
            "expired before UDP_IDLE after last write"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        let ended = poll_once(&mut recv)
            .await
            .expect("download-only session never expired after last write");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(session.sender.closed.load(Ordering::Acquire));
        assert!(
            sessions
                .register(|taken| (!taken(3)).then_some(3))
                .is_some()
        );
    }
}
