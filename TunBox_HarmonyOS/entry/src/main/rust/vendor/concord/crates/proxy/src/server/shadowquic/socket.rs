//! Per-socket `AsyncUdpSocket` wrapper (GRO splitting, GSO forwarding, pre-auth output
//! gate) and drop-on-exceed UDP token bucket (`jlsRateLimiter`).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::time::Instant;

use super::forwarder::JlsForwarder;
use super::state::{FlowPath, IncomingAction};

/// `metacubex/jls-quic-go 732f2fc9a34d` `jls_forwarder.go:22` (`jlsRateLimitBurstPeriod`).
const RATE_LIMIT_BURST_PERIOD: Duration = Duration::from_millis(10);
/// `metacubex/jls-quic-go 732f2fc9a34d` `internal/protocol/protocol.go:111`.
const MAX_PACKET_BUFFER_SIZE: f64 = 1452.0;

pub(super) async fn send_raw(
    raw: &Weak<dyn AsyncUdpSocket>,
    local_v6: bool,
    path: FlowPath,
    contents: &[u8],
) -> io::Result<()> {
    let Some(raw) = raw.upgrade() else {
        return Err(io::ErrorKind::BrokenPipe.into());
    };
    let destination = match (local_v6, path.peer) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => path.peer,
    };
    let transmit = Transmit {
        destination,
        ecn: None,
        contents,
        segment_size: None,
        src_ip: path.local,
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
        "JLS UDP socket remained unwritable",
    ))
}

/// Per-socket `AsyncUdpSocket` wrapper: hands quinn only what belongs to it, splitting Linux
/// GRO batches without disabling GSO, and gates what quinn sends.
pub(super) struct JlsUdpSocket {
    raw: Arc<dyn AsyncUdpSocket>,
    fwd: Arc<JlsForwarder>,
}

impl JlsUdpSocket {
    pub(super) fn new(raw: Arc<dyn AsyncUdpSocket>, fwd: Arc<JlsForwarder>) -> Self {
        Self { raw, fwd }
    }

    /// Moves the segments of one GRO slot that are quinn's to its front and returns their
    /// length. Only the last segment may be shorter than the stride, so the stride holds.
    fn keep_direct(&self, buf: &mut [u8], meta: &RecvMeta) -> usize {
        let len = meta.len.min(buf.len());
        let stride = meta.stride.max(1);
        let mut kept = 0;
        for start in (0..len).step_by(stride) {
            let end = len.min(start + stride);
            let Some(segment) = buf.get(start..end) else {
                break;
            };
            let from = FlowPath {
                peer: meta.addr,
                local: meta.dst_ip,
            };
            if self.fwd.receive(from, segment) == IncomingAction::Direct {
                buf.copy_within(start..end, kept);
                kept += end - start;
            }
        }
        kept
    }
}

impl fmt::Debug for JlsUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JlsUdpSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for JlsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.raw.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.fwd.allow_outgoing(transmit.contents) {
            self.raw.try_send(transmit)
        } else {
            Ok(())
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let count = ready!(self.raw.poll_recv(cx, bufs, meta))?;
            let mut kept = 0;
            for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
                meta.len = self.keep_direct(buf, meta);
                kept += meta.len;
            }
            // quinn skips an emptied slot (`quinn/src/endpoint.rs`, `poll_socket`).
            if kept > 0 {
                return Poll::Ready(Ok(count));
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

/// Drop-on-exceed UDP token bucket matching `metacubex/jls-quic-go 732f2fc9a34d`
/// `jls_forwarder.go:1414-1464` (`jlsRateLimiter`).
pub(super) struct UdpRateLimiter {
    unlimited: bool,
    rate_bytes_per_sec: f64,
    burst: f64,
    available: f64,
    last: Instant,
}

impl UdpRateLimiter {
    pub(super) fn new(rate_bps: u64) -> Self {
        Self::at(rate_bps, Instant::now())
    }

    pub(super) fn at(rate_bps: u64, now: Instant) -> Self {
        if rate_bps == 0 {
            return Self {
                unlimited: true,
                rate_bytes_per_sec: 0.0,
                burst: 0.0,
                available: 0.0,
                last: now,
            };
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "matches Go float64(rateBps) / 8"
        )]
        let rate_bytes_per_sec = rate_bps as f64 / 8.0;
        let burst = (rate_bytes_per_sec * RATE_LIMIT_BURST_PERIOD.as_secs_f64())
            .max(MAX_PACKET_BUFFER_SIZE);
        Self {
            unlimited: false,
            rate_bytes_per_sec,
            burst,
            available: burst,
            last: now,
        }
    }

    pub(super) fn allow(&mut self, bytes: usize) -> bool {
        self.allow_at(bytes, Instant::now())
    }

    pub(super) fn allow_at(&mut self, bytes: usize, now: Instant) -> bool {
        if self.unlimited {
            return true;
        }
        if let Some(elapsed) = now.checked_duration_since(self.last) {
            self.available =
                (self.available + elapsed.as_secs_f64() * self.rate_bytes_per_sec).min(self.burst);
            self.last = now;
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "matches Go float64(n) > l.available"
        )]
        let need = bytes as f64;
        if need > self.available {
            return false;
        }
        self.available -= need;
        true
    }
}
