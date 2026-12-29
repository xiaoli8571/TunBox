use std::collections::VecDeque;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use concord_common::sync::lock;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// One end of a UDP link inside the process. A datagram is in the other end's queue, and that
/// end woken, before `try_send` returns, so a runtime with a paused clock never finds every task
/// idle while one is in flight: it moves the clock only once both ends are quiet. Over loopback
/// sockets it moves the clock whenever the kernel has not delivered yet.
#[derive(Debug)]
pub(crate) struct LinkEnd {
    addr: SocketAddr,
    inbox: Arc<Mutex<LinkQueue>>,
    peer: Arc<Mutex<LinkQueue>>,
}

#[derive(Debug, Default)]
struct LinkQueue {
    datagrams: VecDeque<(Vec<u8>, SocketAddr)>,
    waker: Option<Waker>,
}

pub(crate) fn link(a: SocketAddr, b: SocketAddr) -> (Arc<LinkEnd>, Arc<LinkEnd>) {
    let (to_a, to_b) = (Arc::default(), Arc::default());
    let end = |addr, inbox: &Arc<Mutex<LinkQueue>>, peer: &Arc<Mutex<LinkQueue>>| {
        Arc::new(LinkEnd {
            addr,
            inbox: inbox.clone(),
            peer: peer.clone(),
        })
    };
    (end(a, &to_a, &to_b), end(b, &to_b, &to_a))
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for LinkEnd {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut peer = lock(&self.peer);
        peer.datagrams
            .push_back((transmit.contents.to_vec(), self.addr));
        if let Some(waker) = peer.waker.take() {
            waker.wake();
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut inbox = lock(&self.inbox);
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()) {
            let Some((datagram, from)) = inbox.datagrams.pop_front() else {
                break;
            };
            buf[..datagram.len()].copy_from_slice(&datagram);
            *meta = RecvMeta {
                addr: from,
                len: datagram.len(),
                stride: datagram.len(),
                ecn: None,
                dst_ip: Some(self.addr.ip()),
            };
            count += 1;
        }
        if count == 0 {
            inbox.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}
