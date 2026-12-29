use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

use super::{EVENT_BUFFER, MAX_PUNCH_ATTEMPTS};
use crate::hysteria2::realm::{punch, stun};
use crate::util::lock;

type PunchAttempt = (punch::Metadata, mpsc::Sender<(SocketAddr, punch::Kind)>);

/// Shared demux state referenced by background realm tasks. Holds only a [`Weak`] reference
/// to the raw UDP socket so an in-flight deregister or punch task cannot delay port release
/// once [`PunchSocket`] is dropped on reload.
pub(super) struct PunchShared {
    raw: Weak<dyn AsyncUdpSocket>,
    local_v6: bool,
    attempts: Mutex<HashMap<u64, PunchAttempt>>,
    stun_tx: mpsc::Sender<Vec<u8>>,
    next_id: AtomicU64,
}

impl PunchShared {
    pub(super) fn new(raw: &Arc<dyn AsyncUdpSocket>, stun_tx: mpsc::Sender<Vec<u8>>) -> Self {
        let local_v6 = raw.local_addr().is_ok_and(|a| a.is_ipv6());
        PunchShared {
            raw: Arc::downgrade(raw),
            local_v6,
            attempts: Mutex::new(HashMap::new()),
            stun_tx,
            next_id: AtomicU64::new(1),
        }
    }

    fn map_dest(&self, to: SocketAddr) -> SocketAddr {
        match (self.local_v6, to) {
            (true, SocketAddr::V4(v4)) => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            _ => to,
        }
    }

    pub(super) async fn send_raw(&self, to: SocketAddr, contents: &[u8]) -> io::Result<()> {
        let Some(raw) = self.raw.upgrade() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let destination = self.map_dest(to);
        let transmit = Transmit {
            destination,
            ecn: None,
            contents,
            segment_size: None,
            src_ip: None,
        };
        for _ in 0..4 {
            match raw.try_send(&transmit) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let mut poller = raw.clone().create_io_poller();
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
                }
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "UDP socket remained unwritable",
        ))
    }

    pub(super) fn add_attempt(
        &self,
        metadata: punch::Metadata,
    ) -> Option<(u64, mpsc::Receiver<(SocketAddr, punch::Kind)>)> {
        let mut map = lock(&self.attempts);
        if map.len() >= MAX_PUNCH_ATTEMPTS {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(EVENT_BUFFER);
        map.insert(id, (metadata, tx));
        Some((id, rx))
    }

    pub(super) fn remove_attempt(&self, id: u64) {
        lock(&self.attempts).remove(&id);
    }

    fn intercept(&self, data: &[u8], from: SocketAddr) -> bool {
        if stun::is_message(data) {
            let _ = self.stun_tx.try_send(data.to_vec());
            return true;
        }
        let map = lock(&self.attempts);
        if map.is_empty() {
            return false;
        }
        for (metadata, tx) in map.values() {
            if let Some(kind) = punch::decode(data, metadata) {
                let _ = tx.try_send((from, kind));
                return true;
            }
        }
        false
    }
}

pub(super) struct AttemptGuard<'a> {
    pub(super) shared: &'a PunchShared,
    pub(super) id: u64,
}

impl Drop for AttemptGuard<'_> {
    fn drop(&mut self) {
        self.shared.remove_attempt(self.id);
    }
}

pub(super) struct PunchSocket {
    raw: Arc<dyn AsyncUdpSocket>,
    shared: Arc<PunchShared>,
}

impl PunchSocket {
    pub(super) fn new(raw: Arc<dyn AsyncUdpSocket>, shared: Arc<PunchShared>) -> Self {
        PunchSocket { raw, shared }
    }
}

impl fmt::Debug for PunchSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PunchSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for PunchSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.raw.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.raw.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let count = ready!(self.raw.poll_recv(cx, bufs, meta))?;
            let mut keep = 0usize;
            for idx in 0..count {
                let Some(m) = meta.get(idx).copied() else {
                    continue;
                };
                let intercepted = m.len <= m.stride
                    && bufs
                        .get(idx)
                        .and_then(|slice| slice.get(..m.len))
                        .is_some_and(|data| {
                            let from = SocketAddr::new(m.addr.ip().to_canonical(), m.addr.port());
                            self.shared.intercept(data, from)
                        });
                if intercepted {
                    continue;
                }
                if keep != idx {
                    let bytes = bufs
                        .get(idx)
                        .and_then(|s| s.get(..m.len))
                        .map(<[u8]>::to_vec);
                    if let (Some(bytes), Some(dst)) = (bytes, bufs.get_mut(keep))
                        && let Some(out) = dst.get_mut(..bytes.len())
                    {
                        out.copy_from_slice(&bytes);
                    }
                    if let Some(dst_meta) = meta.get_mut(keep) {
                        *dst_meta = m;
                    }
                }
                keep += 1;
            }
            if keep > 0 {
                return Poll::Ready(Ok(keep));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.raw.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.raw.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.raw.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.raw.may_fragment()
    }
}
