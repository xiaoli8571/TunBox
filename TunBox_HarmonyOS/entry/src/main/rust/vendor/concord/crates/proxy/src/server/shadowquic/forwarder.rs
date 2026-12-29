//! Per-socket QUIC JLS UDP camouflage forwarder (`metacubex/jls-quic-go 732f2fc9a34d`
//! `jls_forwarder.go` and `transport.go`).
//!
//! Each bound UDP socket owns its own [`JlsForwarder`], custom [`JlsCidGenerator`], and
//! [`JlsUdpSocket`] wrapper. Authenticated sessions are tracked per connection by CID, nothing
//! leaves quinn for a connection before it authenticates, and unauthenticated peers are relayed
//! to `jls-upstream` with source-verified replies and drop-on-exceed rate limiting.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use aws_lc_rs::hmac;
use concord_common::Address;
use concord_common::serve::InboundCx;
use quinn::AsyncUdpSocket;
use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::super::inner::{self, response_from_upstream};
use super::classify::{classify_datagram, parse_raw_long_header, sign_cid};
use super::socket::{UdpRateLimiter, send_raw};
use super::state::{CaptureClaim, FlowPath, ForwardState, IncomingAction, SpawnJob};
use crate::util::lock;

/// `metacubex/jls-quic-go 732f2fc9a34d` `jls_forwarder.go:23` (`jlsForwardIdleTimeout`).
pub(super) const FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// How many captures, and how many camouflage flows, one socket holds, and one client
/// address among them (`jls_forwarder.go:39-40,47-48`).
pub(super) const MAX_TABLE_ENTRIES: usize = 256;
pub(super) const MAX_TABLE_ENTRIES_PER_CLIENT: usize = 16;
/// How much of an unauthenticated connection is kept to replay to `jls-upstream`; a whole
/// datagram always fits.
pub(super) const MAX_CAPTURE_BYTES: usize = 64 << 10;
/// `jls-quic-go` `config.go:67` (`DefaultHandshakeIdleTimeout = 5 s`): how long an
/// authenticating capture waits before sweeping to `jls-upstream` fallback.
pub(super) const AUTH_CAPTURE_TTL: Duration = Duration::from_secs(5);
/// Periodic background sweep cadence for expired captures.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Per-flow upload queue depth of a camouflage flow.
pub(super) const FALLBACK_QUEUE: usize = 64;

pub(super) const QUIC_V1_BYTES: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
pub(super) const MIN_QUIC_INITIAL_LEN: usize = 1200;
pub(super) const MIN_DCID_LEN: usize = 8;
pub(super) const MAX_DCID_LEN: usize = 20;
/// Random nonce prefix of a stateless HMAC-SHA256 server CID (`8 B` -> `2^32` birthday bound,
/// deduplicated against live connections by `quinn_proto::Endpoint::new_cid`).
pub(super) const CID_NONCE_LEN: usize = 8;
/// Truncated per-socket HMAC-SHA256 tag suffix of a server CID (`8 B` -> `2^-64` blind forgery bound).
pub(super) const CID_TAG_LEN: usize = 8;
/// 16-byte stateless server CID (`CID_NONCE_LEN + CID_TAG_LEN`, RFC 9000 §5.1 permits 1..=20 B).
/// Recognizes every CID issued by this socket (including `NEW_CONNECTION_ID` active migration)
/// without maintaining an evictable `extra_cids` table or recording unauthenticated `initial_close` CIDs.
pub(super) const LOCAL_CID_LEN: usize = CID_NONCE_LEN + CID_TAG_LEN;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct UpstreamTarget {
    pub(super) addr: String,
    pub(super) proxy: Option<Arc<str>>,
    pub(super) rate_limit: u64,
}

/// Connection-scoped authentication lease owned by `JlsQuicSession`: while it lives, long
/// headers under its server CID may leave and its original DCID stays quinn's.
pub(super) struct AuthHandle {
    fwd: Arc<JlsForwarder>,
    orig_dcid: ConnectionId,
    initial_scid: [u8; LOCAL_CID_LEN],
}

impl Drop for AuthHandle {
    fn drop(&mut self) {
        lock(&self.fwd.state).release_authenticated(self.orig_dcid, self.initial_scid);
    }
}

/// Per-socket QUIC JLS forwarder and connection-scoped auth registry.
pub(in crate::server) struct JlsForwarder {
    raw: Weak<dyn AsyncUdpSocket>,
    local_v6: bool,
    cx: Arc<InboundCx>,
    stop: CancellationToken,
    state: Mutex<ForwardState>,
}

impl JlsForwarder {
    pub(super) fn new(
        raw: &Arc<dyn AsyncUdpSocket>,
        upstream: UpstreamTarget,
        cx: Arc<InboundCx>,
        stop: CancellationToken,
    ) -> Arc<Self> {
        let local_v6 = raw.local_addr().is_ok_and(|a| a.is_ipv6());
        let mut key_bytes = [0u8; 32];
        rand::fill(&mut key_bytes[..]);
        let cid_mac_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
        let fwd = Arc::new(Self {
            raw: Arc::downgrade(raw),
            local_v6,
            cx: cx.clone(),
            stop: stop.clone(),
            state: Mutex::new(ForwardState::new(upstream, cid_mac_key)),
        });
        let sweeper = fwd.clone();
        cx.tasks.spawn(async move {
            let mut interval = tokio::time::interval(SWEEP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = interval.tick() => sweeper.sweep_expired(Instant::now()),
                }
            }
        });
        fwd
    }

    pub(super) fn cid_generator(&self) -> JlsCidGenerator {
        JlsCidGenerator {
            cid_mac_key: lock(&self.state).cid_mac_key(),
        }
    }

    /// Claims the active capture for `(peer, orig_dcid, client_scid)` once per generation.
    pub(super) fn claim_capture(
        &self,
        peer: SocketAddr,
        orig_dcid: ConnectionId,
        client_scid: ConnectionId,
    ) -> Option<CaptureClaim> {
        lock(&self.state).claim_capture(peer, orig_dcid, client_scid)
    }

    /// Atomically consumes the claimed capture and registers `(orig_dcid, initial_scid)`.
    /// Returns `None` if TTL sweep already won the capture.
    pub(super) fn authenticate_claimed(
        self: &Arc<Self>,
        claim: CaptureClaim,
        initial_scid: [u8; LOCAL_CID_LEN],
    ) -> Option<AuthHandle> {
        lock(&self.state)
            .authenticate_claimed(claim, initial_scid)
            .then(|| AuthHandle {
                fwd: self.clone(),
                orig_dcid: claim.0,
                initial_scid,
            })
    }

    pub(super) fn discard_claimed(&self, claim: CaptureClaim) {
        lock(&self.state).discard_claimed(claim);
    }

    pub(super) fn fallback_claimed(self: &Arc<Self>, claim: CaptureClaim) {
        let job = lock(&self.state).fallback_claimed(claim);
        if let Some(job) = job {
            self.spawn_forwarder(job);
        }
    }

    pub(super) fn sweep_expired(self: &Arc<Self>, now: Instant) {
        let jobs = lock(&self.state).sweep_expired(now);
        for job in jobs {
            self.spawn_forwarder(job);
        }
    }

    /// Gates what quinn sends. A long header leaves only under an authenticated server CID.
    /// A short header always leaves: quinn has 1-RTT keys only after authentication, and
    /// [`JlsCidGenerator::validate`] keeps it from sending stateless resets.
    pub(super) fn allow_outgoing(&self, contents: &[u8]) -> bool {
        let Some(&first) = contents.first() else {
            return false;
        };
        if first & 0x80 == 0 {
            return true;
        }
        parse_raw_long_header(contents)
            .filter(|h| {
                h.version == u32::from_be_bytes(QUIC_V1_BYTES) && h.dcid.len() <= MAX_DCID_LEN
            })
            .and_then(|h| <[u8; LOCAL_CID_LEN]>::try_from(h.scid).ok())
            .is_some_and(|scid| lock(&self.state).is_authenticated_cid(&scid))
    }

    /// Classifies one incoming UDP datagram (after GRO segment splitting).
    pub(super) fn receive(self: &Arc<Self>, from: FlowPath, data: &[u8]) -> IncomingAction {
        let (action, job) = classify_datagram(&mut lock(&self.state), from, data, Instant::now());
        if let Some(job) = job {
            self.spawn_forwarder(job);
        }
        action
    }

    fn spawn_forwarder(self: &Arc<Self>, mut job: SpawnJob) {
        let fwd = self.clone();
        self.cx.tasks.spawn(async move {
            if let Some(dst) = Address::parse(&job.upstream.addr) {
                let mut udp = inner::dial_udp(
                    &fwd.cx,
                    dst.clone(),
                    job.upstream.proxy,
                    Some(job.path.peer),
                );
                let mut up_limiter = UdpRateLimiter::new(job.upstream.rate_limit);
                let mut down_limiter = UdpRateLimiter::new(job.upstream.rate_limit);

                let idle = tokio::time::sleep(FORWARD_IDLE_TIMEOUT);
                tokio::pin!(idle);

                loop {
                    tokio::select! {
                        _ = fwd.stop.cancelled() => break,
                        _ = &mut idle => break,
                        upload = job.rx.recv() => {
                            let Some(upload) = upload else { break; };
                            idle.as_mut().reset(Instant::now() + FORWARD_IDLE_TIMEOUT);
                            match upload {
                                Upload::Replay(prefix) => {
                                    for pkt in prefix {
                                        udp.send(&pkt);
                                    }
                                }
                                Upload::Packet(pkt) => {
                                    if up_limiter.allow(pkt.len()) {
                                        udp.send(&pkt);
                                    }
                                }
                            }
                        }
                        maybe_down = udp.recv() => {
                            let Some((pkt, from)) = maybe_down else { break; };
                            if !response_from_upstream(&from, &dst) {
                                continue;
                            }
                            idle.as_mut().reset(Instant::now() + FORWARD_IDLE_TIMEOUT);
                            if down_limiter.allow(pkt.len())
                                && send_raw(&fwd.raw, fwd.local_v6, job.path, &pkt).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
            lock(&fwd.state).close_flow(job.path);
        });
    }
}

pub(super) enum Upload {
    /// Retained packets, sent whole and unlimited (`jls_forwarder.go:1277-1292`).
    Replay(Vec<Vec<u8>>),
    Packet(Vec<u8>),
}

/// Custom stateless 16-byte `ConnectionIdGenerator` (8 B nonce + 8 B per-socket HMAC-SHA256)
/// whose `validate()` rejects unknown short-header CIDs so `quinn-proto` never emits Stateless
/// Resets (`vendor/quinn-proto/src/endpoint.rs:259-272`) and writes zero state on `generate_cid`.
pub(super) struct JlsCidGenerator {
    cid_mac_key: hmac::Key,
}

impl ConnectionIdGenerator for JlsCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut nonce = [0u8; CID_NONCE_LEN];
        rand::fill(&mut nonce[..]);
        let bytes = sign_cid(&self.cid_mac_key, &nonce);
        ConnectionId::new(&bytes)
    }

    fn validate(&self, _cid: &ConnectionId) -> Result<(), InvalidCid> {
        Err(InvalidCid)
    }

    fn cid_len(&self) -> usize {
        LOCAL_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
impl JlsForwarder {
    pub(super) fn authenticating_count(&self) -> usize {
        lock(&self.state).capture_count()
    }

    pub(super) fn authenticating_bytes(&self) -> usize {
        lock(&self.state).capture_bytes()
    }

    pub(super) fn authenticated_count(&self) -> usize {
        lock(&self.state).authenticated_count()
    }

    pub(super) fn probe_count(&self) -> usize {
        lock(&self.state).flow_count(false)
    }

    pub(super) fn fallback_count(&self) -> usize {
        lock(&self.state).flow_count(true)
    }

    pub(super) fn has_probe(&self, peer: SocketAddr) -> bool {
        lock(&self.state).has_flow(peer, false)
    }

    pub(super) fn has_fallback(&self, peer: SocketAddr) -> bool {
        lock(&self.state).has_flow(peer, true)
    }
}
