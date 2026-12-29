//! Per-socket authentication registry, capture table and camouflage flow table.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};

use aws_lc_rs::hmac;
use quinn_proto::ConnectionId;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::classify::{canonical_peer, verify_cid_mac};
use super::forwarder::{
    AUTH_CAPTURE_TTL, FALLBACK_QUEUE, LOCAL_CID_LEN, MAX_CAPTURE_BYTES, MAX_DCID_LEN,
    MAX_TABLE_ENTRIES, MAX_TABLE_ENTRIES_PER_CLIENT, Upload, UpstreamTarget,
};

fn decrement_count<K: Eq + Hash>(map: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(key);
        }
    }
}

fn has_room(peers: impl Iterator<Item = SocketAddr>, peer: SocketAddr) -> bool {
    let ip = peer.ip().to_canonical();
    let (mut total, mut same_client) = (0, 0);
    for other in peers {
        total += 1;
        same_client += usize::from(other.ip().to_canonical() == ip);
    }
    total < MAX_TABLE_ENTRIES && same_client < MAX_TABLE_ENTRIES_PER_CLIENT
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CaptureClaim(pub(super) ConnectionId, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IncomingAction {
    Drop,
    Direct,
}

/// A stranger and the local address it reached, which a wildcard listener must answer from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct FlowPath {
    pub(super) peer: SocketAddr,
    pub(super) local: Option<IpAddr>,
}

pub(super) struct SpawnJob {
    pub(super) path: FlowPath,
    pub(super) rx: mpsc::Receiver<Upload>,
    pub(super) upstream: UpstreamTarget,
}

/// The packets of a connection quinn has not yet authenticated or refused.
struct Capture {
    id: u64,
    claimed: bool,
    path: FlowPath,
    client_scid: ConnectionId,
    packets: Vec<Vec<u8>>,
    bytes: usize,
    started: Instant,
}

impl Capture {
    fn matches_owner(&self, peer: SocketAddr, scid: ConnectionId) -> bool {
        self.path.peer == peer && self.client_scid == scid
    }
}

/// A camouflage relay to `jls-upstream`, removed only by the task that serves it.
struct Flow {
    /// A failed capture takes all its peer's unauthenticated packets (`transport.go:590-594`);
    /// a flow a probe opened leaves a new Initial to the capture table.
    from_capture: bool,
    /// `1 + FALLBACK_QUEUE` places, one for the packet that opens the flow, plus
    /// `MAX_TABLE_ENTRIES_PER_CLIENT` that single packets never take: one for each capture
    /// that can still fall back into the flow. No more can pile up, since a flow a capture
    /// fell back into takes its peer's packets and no new capture starts.
    tx: mpsc::Sender<Upload>,
}

pub(super) struct ForwardState {
    authenticated_cids: HashMap<[u8; LOCAL_CID_LEN], usize>,
    authenticated_orig_dcids: HashMap<ConnectionId, usize>,
    cid_mac_key: hmac::Key,
    captures: HashMap<ConnectionId, Capture>,
    capture_seq: u64,
    flows: HashMap<FlowPath, Flow>,
    upstream: UpstreamTarget,
}

impl ForwardState {
    pub(super) fn new(upstream: UpstreamTarget, cid_mac_key: hmac::Key) -> Self {
        Self {
            authenticated_cids: HashMap::new(),
            authenticated_orig_dcids: HashMap::new(),
            cid_mac_key,
            captures: HashMap::new(),
            capture_seq: 0,
            flows: HashMap::new(),
            upstream,
        }
    }

    pub(super) fn cid_mac_key(&self) -> hmac::Key {
        self.cid_mac_key.clone()
    }

    pub(super) fn feed_flow(&self, path: FlowPath, data: &[u8]) -> bool {
        let Some(flow) = self.flows.get(&path) else {
            return false;
        };
        if flow.tx.capacity() > MAX_TABLE_ENTRIES_PER_CLIENT {
            let _ = flow.tx.try_send(Upload::Packet(data.to_vec()));
        }
        true
    }

    pub(super) fn feed_capture_flow(&self, path: FlowPath, data: &[u8]) -> bool {
        self.flows.get(&path).is_some_and(|flow| flow.from_capture) && self.feed_flow(path, data)
    }

    /// `path` must have no flow yet.
    pub(super) fn open_probe_flow(&mut self, path: FlowPath, data: &[u8]) -> Option<SpawnJob> {
        self.open_flow(path, vec![data.to_vec()], false)
    }

    fn open_flow(
        &mut self,
        path: FlowPath,
        prefix: Vec<Vec<u8>>,
        from_capture: bool,
    ) -> Option<SpawnJob> {
        if !has_room(self.flows.keys().map(|p| p.peer), path.peer) {
            return None;
        }
        let (tx, rx) = mpsc::channel(1 + FALLBACK_QUEUE + MAX_TABLE_ENTRIES_PER_CLIENT);
        let _ = tx.try_send(Upload::Replay(prefix));
        self.flows.insert(path, Flow { from_capture, tx });
        Some(SpawnJob {
            path,
            rx,
            upstream: self.upstream.clone(),
        })
    }

    pub(super) fn close_flow(&mut self, path: FlowPath) {
        self.flows.remove(&path);
    }

    pub(super) fn claim_capture(
        &mut self,
        peer: SocketAddr,
        orig_dcid: ConnectionId,
        client_scid: ConnectionId,
    ) -> Option<CaptureClaim> {
        let peer = canonical_peer(peer);
        let capture = self.captures.get_mut(&orig_dcid)?;
        (!capture.claimed && capture.matches_owner(peer, client_scid)).then(|| {
            capture.claimed = true;
            CaptureClaim(orig_dcid, capture.id)
        })
    }

    /// `None` once the capture the claim names is gone, whatever holds its DCID now.
    fn take_claimed(&mut self, claim: CaptureClaim) -> Option<Capture> {
        (self.captures.get(&claim.0)?.id == claim.1).then(|| self.captures.remove(&claim.0))?
    }

    pub(super) fn authenticate_claimed(
        &mut self,
        claim: CaptureClaim,
        initial_scid: [u8; LOCAL_CID_LEN],
    ) -> bool {
        if self.take_claimed(claim).is_none() {
            return false;
        }
        *self.authenticated_cids.entry(initial_scid).or_insert(0) += 1;
        *self.authenticated_orig_dcids.entry(claim.0).or_insert(0) += 1;
        true
    }

    pub(super) fn release_authenticated(
        &mut self,
        orig_dcid: ConnectionId,
        initial_scid: [u8; LOCAL_CID_LEN],
    ) {
        decrement_count(&mut self.authenticated_cids, &initial_scid);
        decrement_count(&mut self.authenticated_orig_dcids, &orig_dcid);
    }

    /// Forgets a capture that authenticated and was then refused: it must not reach
    /// `jls-upstream`.
    pub(super) fn discard_claimed(&mut self, claim: CaptureClaim) {
        self.take_claimed(claim);
    }

    pub(super) fn fallback_claimed(&mut self, claim: CaptureClaim) -> Option<SpawnJob> {
        let capture = self.take_claimed(claim)?;
        self.fall_back(capture)
    }

    pub(super) fn sweep_expired(&mut self, now: Instant) -> Vec<SpawnJob> {
        let expired: Vec<_> = self
            .captures
            .extract_if(|_, c| now.saturating_duration_since(c.started) >= AUTH_CAPTURE_TTL)
            .collect();
        expired
            .into_iter()
            .filter_map(|(_, capture)| self.fall_back(capture))
            .collect()
    }

    fn fall_back(&mut self, capture: Capture) -> Option<SpawnJob> {
        if let Some(flow) = self.flows.get_mut(&capture.path) {
            flow.from_capture = true;
            let _ = flow.tx.try_send(Upload::Replay(capture.packets));
            return None;
        }
        self.open_flow(capture.path, capture.packets, true)
    }

    pub(super) fn is_authenticated_cid(&self, scid: &[u8; LOCAL_CID_LEN]) -> bool {
        self.authenticated_cids.contains_key(scid)
    }

    pub(super) fn is_authenticated_orig_dcid(&self, dcid: &ConnectionId) -> bool {
        self.authenticated_orig_dcids.contains_key(dcid)
    }

    /// Whether packets for `cid` belong to quinn. Only an authenticated client ever sees a CID
    /// this socket signed, so one stays quinn's after its connection closes.
    pub(super) fn is_known_server_cid(&self, cid: &[u8; LOCAL_CID_LEN]) -> bool {
        self.authenticated_cids.contains_key(cid) || verify_cid_mac(&self.cid_mac_key, cid)
    }

    pub(super) fn match_capture(
        &mut self,
        peer: SocketAddr,
        dcid: ConnectionId,
        raw_scid: &[u8],
        data: &[u8],
    ) -> Option<IncomingAction> {
        let capture = self.captures.get_mut(&dcid)?;
        if raw_scid.len() > MAX_DCID_LEN
            || !capture.matches_owner(peer, ConnectionId::new(raw_scid))
        {
            return Some(IncomingAction::Drop);
        }
        if capture.bytes + data.len() <= MAX_CAPTURE_BYTES {
            capture.bytes += data.len();
            capture.packets.push(data.to_vec());
        } else {
            // What is kept stays a prefix: nothing later fits either.
            capture.bytes = MAX_CAPTURE_BYTES;
        }
        Some(IncomingAction::Direct)
    }

    pub(super) fn admit_capture(
        &mut self,
        path: FlowPath,
        orig_dcid: ConnectionId,
        client_scid: ConnectionId,
        data: &[u8],
        now: Instant,
    ) -> bool {
        if !has_room(self.captures.values().map(|c| c.path.peer), path.peer) {
            return false;
        }
        self.capture_seq = self.capture_seq.wrapping_add(1);
        let capture = Capture {
            id: self.capture_seq,
            claimed: false,
            path,
            client_scid,
            packets: vec![data.to_vec()],
            bytes: data.len(),
            started: now,
        };
        self.captures.insert(orig_dcid, capture);
        true
    }
}

#[cfg(test)]
impl ForwardState {
    pub(super) fn capture_count(&self) -> usize {
        self.captures.len()
    }

    pub(super) fn capture_bytes(&self) -> usize {
        self.captures.values().map(|c| c.bytes).sum()
    }

    pub(super) fn authenticated_count(&self) -> usize {
        self.authenticated_cids.values().sum()
    }

    pub(super) fn flow_count(&self, from_capture: bool) -> usize {
        self.flows
            .values()
            .filter(|f| f.from_capture == from_capture)
            .count()
    }

    pub(super) fn has_flow(&self, peer: SocketAddr, from_capture: bool) -> bool {
        let peer = canonical_peer(peer);
        self.flows
            .iter()
            .any(|(path, f)| path.peer == peer && f.from_capture == from_capture)
    }
}
