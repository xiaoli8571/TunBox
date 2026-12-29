use std::future::poll_fn;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use super::*;

impl Stack {
    pub(crate) fn serve_tcp_echo(self: &Arc<Self>, port: u16) -> JoinHandle<()> {
        let (accepted, mut streams) = mpsc::unbounded_channel();
        lock(&self.inner).listeners.insert(port, accepted);
        tokio::spawn(async move {
            while let Some(stream) = streams.recv().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    let _ = writer.shutdown().await;
                });
            }
        })
    }

    /// Reads each connection to its end and answers with the byte count, big-endian, so an
    /// upload test sends no large segment back.
    pub(crate) fn serve_tcp_count(self: &Arc<Self>, port: u16) -> JoinHandle<()> {
        let (accepted, mut streams) = mpsc::unbounded_channel();
        lock(&self.inner).listeners.insert(port, accepted);
        tokio::spawn(async move {
            while let Some(mut stream) = streams.recv().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 << 10];
                    let mut total = 0u64;
                    while let Ok(n @ 1..) = stream.read(&mut buf).await {
                        total += n as u64;
                    }
                    let _ = stream.write_all(&total.to_be_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        })
    }

    fn bind_udp_at(self: &Arc<Self>, port: u16) -> io::Result<UdpPort> {
        let mut inner = lock(&self.inner);
        if inner.udp.contains_key(&port) {
            return Err(io::Error::from(io::ErrorKind::AddrInUse));
        }
        inner.udp.insert(port, UdpSlot::default());
        drop(inner);
        Ok(self.udp_port(port))
    }

    pub(crate) fn serve_udp(
        self: &Arc<Self>,
        port: u16,
        answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) -> JoinHandle<()> {
        let Ok(socket) = self.bind_udp_at(port) else {
            return tokio::spawn(async {});
        };
        let mtu = lock(&self.inner).tx.mtu;
        tokio::spawn(async move {
            let mut buf = vec![0u8; mtu];
            while let Ok((n, from)) = poll_fn(|cx| socket.poll_recv_from(cx, &mut buf)).await {
                if let Some(reply) = buf.get(..n).and_then(&answer) {
                    let _ = socket.send_to(&reply, from).await;
                }
            }
        })
    }
}
