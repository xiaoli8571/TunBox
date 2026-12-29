use super::*;

impl Device for TunDevice {
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, buf)
    }

    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_send(cx, packet)
    }

    const BATCH: usize = concord_platform::UTUN_BATCH;

    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        stride: usize,
        lens: &mut [usize],
    ) -> Poll<io::Result<usize>> {
        use std::io::IoSliceMut;
        use std::os::fd::AsRawFd;

        let mut slots: [IoSliceMut<'_>; MAX_BATCH] =
            std::array::from_fn(|_| IoSliceMut::new(&mut []));
        let mut count = 0;
        for (slot, chunk) in slots
            .iter_mut()
            .zip(buf.chunks_exact_mut(stride))
            .take(lens.len())
        {
            *slot = IoSliceMut::new(chunk);
            count += 1;
        }
        let batch = slots.get_mut(..count).unwrap_or_default();
        let DeviceIo::Tokio(device) = &self.inner;
        let fd = device.as_raw_fd();
        device.poll_read_with(cx, || {
            match concord_platform::utun_recv_batch(fd, batch, lens) {
                // An empty queue is EAGAIN. 0 means the socket is closed for reading, a state
                // clearing the readiness does not end.
                Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
                result => result,
            }
        })
    }

    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        packets: &[&[u8]],
        failed: &mut usize,
    ) -> Poll<usize> {
        use std::os::fd::AsRawFd;

        let small = packets
            .iter()
            .take_while(|packet| packet.len() <= concord_platform::UTUN_BATCH_FRAME)
            .count();
        if let Some(run) = packets.get(..small).filter(|run| run.len() > 1) {
            match concord_platform::utun_send_batch(self.inner.as_raw_fd(), run) {
                Ok(0) => {}
                Ok(sent) => return Poll::Ready(sent),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    *failed += run.len();
                    return Poll::Ready(run.len());
                }
            }
        }
        send_one(self, cx, packets, failed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod tests {
    use std::future::poll_fn;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    /// A datagram socket stands in for utun: both are sockets `recvmsg_x` reads one frame
    /// at a time from, each behind a 4-byte address family.
    fn device() -> (TunDevice, UnixDatagram) {
        let (near, far) = UnixDatagram::pair().unwrap();
        (TunDevice::adopt(near.into()).unwrap(), far)
    }

    fn send(peer: &UnixDatagram, payload: u8) {
        peer.send(&[0, 0, 0, 2, payload]).unwrap();
    }

    fn poll_one(device: &TunDevice, cx: &mut Context<'_>) -> Poll<u8> {
        let mut buf = [0u8; 64];
        let mut lens = [0usize; 1];
        let received = std::task::ready!(device.poll_recv_batch(cx, &mut buf, 64, &mut lens));
        assert_eq!((received.unwrap(), lens[0]), (1, 1));
        Poll::Ready(buf[0])
    }

    async fn within<T>(wait: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the read did not finish")
    }

    #[tokio::test]
    async fn an_unreadable_utun_is_not_read() {
        let (device, peer) = device();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(poll_one(&device, &mut cx).is_pending());

        send(&peer, 7);
        // Nothing has yielded, so the reactor has not reported the descriptor readable.
        assert!(poll_one(&device, &mut cx).is_pending());

        assert_eq!(within(poll_fn(|cx| poll_one(&device, cx))).await, 7);
    }

    #[tokio::test]
    async fn a_utun_closed_for_reading_fails_the_read() {
        let (near, _far) = UnixDatagram::pair().unwrap();
        near.shutdown(std::net::Shutdown::Read).unwrap();
        let device = TunDevice::adopt(near.into()).unwrap();
        let mut buf = [0u8; 64];
        let mut lens = [0usize; 1];

        let read = within(poll_fn(|cx| {
            device.poll_recv_batch(cx, &mut buf, 64, &mut lens)
        }))
        .await;

        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_packet_after_a_drained_utun_wakes_the_reader() {
        let (device, peer) = device();
        let device = Arc::new(device);
        send(&peer, 1);
        assert_eq!(within(poll_fn(|cx| poll_one(&device, cx))).await, 1);

        let (waiting, drained) = tokio::sync::oneshot::channel();
        // A task of its own: the timeout below must not poll the reader when it expires.
        let reader = tokio::spawn(async move {
            let mut waiting = Some(waiting);
            poll_fn(|cx| {
                let polled = poll_one(&device, cx);
                if polled.is_pending()
                    && let Some(waiting) = waiting.take()
                {
                    waiting.send(()).unwrap();
                }
                polled
            })
            .await
        });
        within(drained).await.unwrap();
        send(&peer, 2);
        assert_eq!(within(reader).await.unwrap(), 2);
    }
}
