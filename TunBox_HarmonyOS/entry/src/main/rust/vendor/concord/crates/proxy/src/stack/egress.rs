use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use concord_netstack::Egress;
use concord_netstack::wire::L4Checksum;
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, MtuWatcher};
use tokio::sync::{Notify, mpsc};

use crate::util::lock;

/// The MTU tsnet gives its TUN device (`tstun.DefaultTUNMTU`), the one path that takes GSO frames.
pub const TAILSCALE_MTU: usize = 1280;
pub const OUTBOUND_QUEUE: usize = 1024;
pub const GSO_MAX_SEGMENTS: usize = 128;
pub(super) const MAX_TX_BACKLOG: usize = 256;
pub(super) const GSO_SEGMENT_LIMIT: usize = 61_440;
pub(super) const GSO_POOL_LIMIT: usize =
    ((MAX_TX_BACKLOG + OUTBOUND_QUEUE) * TAILSCALE_MTU).div_ceil(GSO_SEGMENT_LIMIT);

pub struct Outbound {
    pub packet: Packet,
    pub gso_size: u16,
    units: u16,
}

impl Outbound {
    /// Queue units held by this frame: 1 for a plain `PacketBufPool` packet (4 KiB backing
    /// buffer), or `ceil(buf_capacity / mtu)` for a GSO buffer (~52 for a 64 KiB buffer at MTU 1280).
    pub(super) fn units(&self) -> usize {
        usize::from(self.units)
    }
}

/// Outbound queue, buffer pools, and capacity accounting shared across `Inner`'s send paths.
pub(super) struct TxState {
    pub(super) queue: VecDeque<Outbound>,
    pub(super) units: usize,
    pub(super) pool: PacketBufPool,
    pub(super) gso_pool: Arc<Mutex<Vec<Packet>>>,
    pub(super) mtu: usize,
    pub(super) gso: bool,
}

impl TxState {
    pub(super) fn new(gso_pool: Arc<Mutex<Vec<Packet>>>, mtu: usize, gso: bool) -> Self {
        Self {
            queue: VecDeque::new(),
            units: 0,
            pool: PacketBufPool::new(0),
            gso_pool,
            mtu,
            gso,
        }
    }

    pub(super) fn out(&mut self) -> Out<'_> {
        Out {
            queue: &mut self.queue,
            queued_units: &mut self.units,
            pool: &mut self.pool,
            gso_pool: &self.gso_pool,
            mtu: self.mtu,
            gso: self.gso,
        }
    }

    pub(super) fn has_room(&self) -> bool {
        self.queue.is_empty() || self.units < MAX_TX_BACKLOG
    }

    pub(super) fn pop(&mut self) -> Option<Outbound> {
        let item = self.queue.pop_front()?;
        self.units = self.units.saturating_sub(item.units());
        Some(item)
    }

    pub(super) fn push_front(&mut self, item: Outbound) {
        self.units += item.units();
        self.queue.push_front(item);
    }
}

/// Builds the stack's packets into buffers from gotatun's pool, at most one MTU each unless GSO
/// is enabled for this tunnel.
pub(super) struct Out<'a> {
    queue: &'a mut VecDeque<Outbound>,
    queued_units: &'a mut usize,
    pool: &'a mut PacketBufPool,
    gso_pool: &'a Mutex<Vec<Packet>>,
    mtu: usize,
    gso: bool,
}

impl Egress for Out<'_> {
    fn gso_checksum(&self) -> L4Checksum {
        if self.gso {
            L4Checksum::Pseudo
        } else {
            L4Checksum::Full
        }
    }

    fn segment_limit(&self) -> usize {
        if self.gso { GSO_SEGMENT_LIMIT } else { 0 }
    }

    fn max_segments(&self) -> usize {
        if self.gso {
            GSO_MAX_SEGMENTS
        } else {
            usize::MAX
        }
    }

    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        self.send_segmented(0, build)
    }

    fn send_segmented(
        &mut self,
        segment: u16,
        build: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
    ) -> bool {
        if !self.queue.is_empty() && *self.queued_units >= MAX_TX_BACKLOG {
            return false;
        }
        let (room, mut packet) = if segment > 0 {
            let room = usize::from(u16::MAX);
            let mut packet = lock(self.gso_pool).pop().unwrap_or_default();
            packet.buf_mut().resize(room, 0);
            (room, packet)
        } else {
            let mut packet = self.pool.get();
            packet.buf_mut().resize(self.mtu, 0);
            (self.mtu, packet)
        };
        if let Some(len) = packet.get_mut(..room).and_then(build) {
            packet.truncate(len);
            let units = if segment > 0 {
                let cap = packet.buf_mut().capacity();
                u16::try_from(cap.div_ceil(self.mtu.max(1)).max(1)).unwrap_or(u16::MAX)
            } else {
                1
            };
            let outbound = Outbound {
                packet,
                gso_size: segment,
                units,
            };
            *self.queued_units += outbound.units();
            self.queue.push_back(outbound);
        } else if segment > 0 {
            let mut pool = lock(self.gso_pool);
            if pool.len() < GSO_POOL_LIMIT {
                pool.push(packet);
            }
        }
        true
    }
}

pub struct StackRecv {
    pub(super) rx: mpsc::Receiver<Outbound>,
    pub(super) gso_pool: Arc<Mutex<Vec<Packet>>>,
    pub(super) channel_units: Arc<AtomicUsize>,
    pub(super) tx_space: Arc<Notify>,
    pub(super) gso: bool,
    pub(super) mtu: MtuWatcher,
}

impl StackRecv {
    fn release_units(&self, units: usize) {
        if self.gso && units > 0 {
            self.channel_units.fetch_sub(units, Ordering::AcqRel);
            self.tx_space.notify_one();
        }
    }

    /// Waits for the stack's next packet and takes up to `max` in all into `out`, for a
    /// carrier that seals and sends a batch at a time.
    pub(crate) async fn recv_many(&mut self, out: &mut Vec<Packet>, max: usize) -> io::Result<()> {
        if max == 0 {
            return Ok(());
        }
        let Some(first) = self.rx.recv().await else {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        };
        let mut freed = first.units();
        out.push(first.packet);
        while out.len() < max {
            match self.rx.try_recv() {
                Ok(more) => {
                    freed += more.units();
                    out.push(more.packet);
                }
                Err(_) => break,
            }
        }
        self.release_units(freed);
        Ok(())
    }

    /// Like `recv_many`, preserving each frame's TCP GSO segment size for carriers that split it.
    pub async fn recv_many_gso(&mut self, out: &mut Vec<Outbound>, max: usize) -> io::Result<()> {
        let before = out.len();
        if self.rx.recv_many(out, max).await == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if self.gso {
            let freed: usize = out
                .get(before..)
                .unwrap_or_default()
                .iter()
                .map(Outbound::units)
                .sum();
            self.release_units(freed);
        }
        Ok(())
    }

    /// Returns sent GSO buffers to the lazy pool so steady-state sends avoid 64 KiB allocations.
    pub fn recycle_gso(&self, batch: &mut Vec<Outbound>) {
        let mut pool = lock(&self.gso_pool);
        for item in batch.drain(..) {
            if item.gso_size > 0 && pool.len() < GSO_POOL_LIMIT {
                pool.push(item.packet);
            }
        }
    }
}

impl IpRecv for StackRecv {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        loop {
            let Some(outbound) = self.rx.recv().await else {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            };
            self.release_units(outbound.units());
            if let Ok(ip) = outbound.packet.try_into_ip() {
                return Ok(std::iter::once(ip));
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}
