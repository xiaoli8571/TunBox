use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::packet::{PacketSession, recv_packet, send_packet};
use concord_common::{Address, PacketBuf, Tasks};
use rand::RngExt;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::cipher::PacketCipher;
use super::frame::{self, DataFrame};
use super::meta::{self, META_LEN, Meta, NONCE_LEN, TAG_LEN, invalid};
use super::padding;
use super::pattern::Pattern;
use super::session::Session;
use super::underlay::{Link, Queues, Wire};
use crate::util::lock;

pub(crate) const PACKET_OVERHEAD: usize = NONCE_LEN + META_LEN + TAG_LEN * 2;
pub(crate) const NON_HEADER: usize = NONCE_LEN + META_LEN + TAG_LEN;
const KEY_LIFE: Duration = Duration::from_secs(60);
const IDLE_BASE: Duration = Duration::from_secs(120);
pub(crate) const TICK: Duration = Duration::from_secs(5);
pub(crate) const OUT_QUEUE: usize = 32;
pub(crate) const INBOUND_QUEUE: usize = 256;
pub(crate) const EVENT_QUEUE: usize = 256;
pub(crate) const MAX_PADDING: usize = 255;

pub(crate) struct Inbound {
    pub(crate) meta: Meta,
    pub(crate) payload: Vec<u8>,
}

/// How one underlay's or session's datagrams are built, the same at both ends.
pub(crate) struct Datagrams {
    pub(crate) cipher: PacketCipher,
    pub(crate) pattern: Arc<Pattern>,
    pub(crate) user: Arc<str>,
    mtu: usize,
}

impl Datagrams {
    pub(crate) fn new(key: &[u8; 32], user: &str, pattern: Arc<Pattern>, mtu: usize) -> Datagrams {
        Datagrams {
            cipher: PacketCipher::new(key, user, pattern.nonce.clone()),
            pattern,
            user: Arc::from(user),
            mtu,
        }
    }

    /// Plaintext bytes one datagram carries in a data segment; `low` says whether the peer
    /// takes low entropy data.
    pub(crate) fn fragment_size(&self, low: bool) -> usize {
        let room = self.mtu.saturating_sub(PACKET_OVERHEAD);
        match self.pattern.low_entropy.filter(|_| low) {
            Some(low) => padding::params(low.mode)
                .map_or(room, |params| room / padding::CHUNK * params.source_bytes),
            None => room,
        }
    }

    fn padding_cap(&self, payload: usize, existing: usize, configured: usize) -> usize {
        let room = self.mtu.saturating_sub(payload + PACKET_OVERHEAD);
        let base = if room <= existing {
            0
        } else {
            (room - existing).min(MAX_PADDING)
        };
        base.min(configured)
    }

    pub(crate) fn session(
        &self,
        kind: u8,
        id: u32,
        seq: u32,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let cap = self.padding_cap(payload.len(), 0, self.pattern.max_end);
        let padding = padding::session_padding(cap, PACKET_OVERHEAD + payload.len(), &self.user);
        let mut out = Vec::with_capacity(PACKET_OVERHEAD + payload.len() + padding.len());
        frame::write_session(
            &mut self.cipher.sealer(),
            kind,
            id,
            seq,
            payload,
            &padding,
            &mut out,
        )?;
        Ok(out)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "packet data frame encodes all Mieru dataAck header fields"
    )]
    pub(crate) fn data(
        &self,
        kind: u8,
        id: u32,
        seq: u32,
        ack: (u32, u16),
        fragment: u8,
        payload: &[u8],
        low: bool,
    ) -> io::Result<Vec<u8>> {
        let low = self
            .pattern
            .low_entropy
            .filter(|_| low && matches!(kind, meta::DATA_C2S | meta::DATA_S2C));
        let wire_len = match low {
            Some(low) => padding::encoded_len(payload.len(), low.mode)?,
            None => payload.len(),
        };
        let prefix =
            padding::middle_padding(self.padding_cap(wire_len, 0, self.pattern.max_middle));
        let suffix =
            padding::middle_padding(self.padding_cap(wire_len, prefix.len(), self.pattern.max_end));
        let frame = DataFrame {
            kind,
            id,
            seq,
            unack: ack.0,
            window: ack.1,
            fragment,
            prefix: &prefix,
            suffix: &suffix,
            payload,
            low,
        };
        let mut out = Vec::with_capacity(PACKET_OVERHEAD + wire_len + prefix.len() + suffix.len());
        frame::write_data(&mut self.cipher.sealer(), &frame, &mut out)?;
        if low.is_some() && out.len() > self.mtu {
            return Err(invalid("low entropy datagram exceeds the MTU"));
        }
        Ok(out)
    }
}

/// A local socket, or the packet session of a `dialer-proxy` node, as mihomo's
/// `mieruPacketDialer` listens through the node's dialer.
pub(super) enum Carrier {
    Socket(UdpSocket),
    Session(Arc<dyn PacketSession>),
}

impl From<UdpSocket> for Carrier {
    fn from(socket: UdpSocket) -> Self {
        Carrier::Socket(socket)
    }
}

impl Carrier {
    async fn send_to(&self, datagram: &[u8], server: SocketAddr) -> io::Result<()> {
        match self {
            Carrier::Socket(socket) => socket.send_to(datagram, server).await.map(drop),
            Carrier::Session(session) => {
                let mut pkt = PacketBuf::with_headroom(session.headroom());
                pkt.extend_from_slice(datagram);
                send_packet(&**session, &mut pkt, &Address::Socket(server)).await
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        match self {
            Carrier::Socket(socket) => socket
                .recv_from(buf)
                .await
                .map(|(len, from)| (len, Some(from))),
            Carrier::Session(session) => {
                let (pkt, from) = recv_packet(&**session).await?;
                let len = pkt.len().min(buf.len());
                buf.get_mut(..len)
                    .ok_or_else(|| io::Error::other("short buffer"))?
                    .copy_from_slice(pkt.as_slice().get(..len).unwrap_or_default());
                let from = match from {
                    Address::Socket(addr) => Some(addr),
                    Address::Domain(..) => None,
                };
                Ok((len, from))
            }
        }
    }
}

pub(super) struct PacketUnderlay {
    me: Weak<PacketUnderlay>,
    socket: Carrier,
    server: SocketAddr,
    pub(super) datagrams: Datagrams,
    sessions: Mutex<HashMap<u32, mpsc::Sender<Inbound>>>,
    pub(super) die: CancellationToken,
    born: Instant,
    last_used: Mutex<Instant>,
    idle_limit: Duration,
    volume_limit: u64,
    bytes: AtomicU64,
    pub(super) tasks: Tasks,
}

impl PacketUnderlay {
    #[expect(
        clippy::too_many_arguments,
        reason = "the carrier, its credentials, its limits and its owner, each given once"
    )]
    pub(super) fn start(
        socket: impl Into<Carrier>,
        server: SocketAddr,
        key: &[u8; 32],
        user: &str,
        pattern: Arc<Pattern>,
        mtu: usize,
        factor: usize,
        tasks: &Tasks,
    ) -> Arc<PacketUnderlay> {
        let underlay = Arc::new_cyclic(|me| PacketUnderlay {
            me: me.clone(),
            socket: socket.into(),
            server,
            datagrams: Datagrams::new(key, user, pattern, mtu),
            sessions: Mutex::new(HashMap::new()),
            die: tasks.child_token(),
            born: Instant::now(),
            last_used: Mutex::new(Instant::now()),
            idle_limit: IDLE_BASE + Duration::from_secs(rand::rng().random_range(0..61)),
            volume_limit: (512u64 << 20) << factor.min(8),
            bytes: AtomicU64::new(0),
            tasks: tasks.clone(),
        });
        tasks.spawn(read_loop(underlay.clone()));
        underlay
    }

    pub(super) async fn transmit(&self, datagram: &[u8]) -> io::Result<()> {
        match self.socket.send_to(datagram, self.server).await {
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) => {}
            Err(err) => return Err(err),
        }
        self.bytes
            .fetch_add(datagram.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn remove(&self, id: u32) {
        lock(&self.sessions).remove(&id);
        *lock(&self.last_used) = Instant::now();
    }

    fn route(&self, id: u32, segment: Inbound) -> bool {
        let inbound = lock(&self.sessions).get(&id).cloned();
        match inbound {
            Some(inbound) => {
                let _ = inbound.try_send(segment);
                true
            }
            None => false,
        }
    }

    async fn dispatch(&self, segment: Inbound) -> io::Result<()> {
        match segment.meta {
            Meta::Session { kind, id, .. } => {
                if matches!(
                    kind,
                    meta::OPEN_RESPONSE | meta::CLOSE_REQUEST | meta::CLOSE_RESPONSE
                ) {
                    self.route(id, segment);
                }
            }
            Meta::Data {
                kind, id, unack, ..
            } => {
                if matches!(kind, meta::DATA_S2C | meta::DATA_S2C_LOW | meta::ACK_S2C)
                    && !self.route(id, segment)
                {
                    let close = self
                        .datagrams
                        .session(meta::CLOSE_REQUEST, id, unack, &[])?;
                    self.transmit(&close).await?;
                }
            }
        }
        Ok(())
    }

    fn idle_expired(&self) -> bool {
        lock(&self.sessions).is_empty() && lock(&self.last_used).elapsed() > self.idle_limit
    }
}

pub(super) fn parse(cipher: &PacketCipher, raw: &[u8]) -> io::Result<Inbound> {
    if raw.len() < NON_HEADER {
        return Err(invalid("short datagram"));
    }
    let (nonce, rest) = raw.split_at(NONCE_LEN);
    let (sealed, rest) = rest.split_at(META_LEN + TAG_LEN);
    let meta = Meta::decode(&cipher.open(nonce, sealed)?)?;
    let payload = parse_payload(cipher, nonce, meta, rest)?;
    Ok(Inbound { meta, payload })
}

pub(crate) fn parse_payload(
    cipher: &PacketCipher,
    nonce: &[u8],
    meta: Meta,
    rest: &[u8],
) -> io::Result<Vec<u8>> {
    match meta {
        Meta::Session {
            payload_len,
            suffix_len,
            ..
        } => payload(
            cipher,
            nonce,
            rest,
            usize::from(payload_len),
            usize::from(suffix_len),
            None,
        ),
        Meta::Data {
            kind,
            prefix_len,
            payload_len,
            suffix_len,
            low,
            ..
        } => {
            let rest = rest
                .get(usize::from(prefix_len)..)
                .ok_or_else(|| invalid("padding prefix exceeds the datagram"))?;
            let low = meta::is_low_entropy(kind).then_some(low);
            payload(
                cipher,
                nonce,
                rest,
                usize::from(payload_len),
                usize::from(suffix_len),
                low,
            )
        }
    }
}

fn payload(
    cipher: &PacketCipher,
    nonce: &[u8],
    rest: &[u8],
    len: usize,
    suffix: usize,
    low: Option<meta::LowEntropyMeta>,
) -> io::Result<Vec<u8>> {
    if len == 0 {
        return if rest.len() == suffix {
            Ok(Vec::new())
        } else {
            Err(invalid("padding size does not match"))
        };
    }
    let wire = len + TAG_LEN;
    if rest.len() != wire + suffix {
        return Err(invalid("payload size does not match"));
    }
    let sealed = rest.get(..wire).ok_or_else(|| invalid("short payload"))?;
    let Some(low) = low else {
        return cipher.open(nonce, sealed);
    };
    cipher.open(nonce, &padding::restore_sealed(sealed, low)?)
}

impl Link for PacketUnderlay {
    fn close(&self) {
        self.die.cancel();
        lock(&self.sessions).clear();
    }
}

impl Wire for PacketUnderlay {
    fn open_session(&self, id: u32) -> io::Result<Queues> {
        if self.die.is_cancelled() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let me = self
            .me
            .upgrade()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let (events, events_rx) = mpsc::channel(EVENT_QUEUE);
        let (out, out_rx) = mpsc::channel(OUT_QUEUE);
        let (inbound, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
        let mut sessions = lock(&self.sessions);
        if sessions.contains_key(&id) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        sessions.insert(id, inbound);
        drop(sessions);
        *lock(&self.last_used) = Instant::now();
        self.tasks
            .spawn(Session::new(me, id, events, inbound_rx).run(out_rx));
        Ok((out, events_rx))
    }

    fn is_closed(&self) -> bool {
        self.die.is_cancelled()
    }

    fn usable(&self) -> bool {
        if self.is_closed()
            || self.born.elapsed() >= KEY_LIFE
            || self.bytes.load(Ordering::Relaxed) > self.volume_limit
        {
            return false;
        }
        !(lock(&self.sessions).is_empty() && lock(&self.last_used).elapsed() > self.idle_limit)
    }
}

async fn read_loop(underlay: Arc<PacketUnderlay>) {
    let mut buf = vec![0u8; 2048];
    let mut tick = tokio::time::interval(TICK);
    let result: io::Result<()> = async {
        loop {
            tokio::select! {
                _ = underlay.die.cancelled() => return Ok(()),
                _ = tick.tick() => {
                    if underlay.idle_expired() {
                        return Ok(());
                    }
                }
                got = underlay.socket.recv_from(&mut buf) => {
                    let (len, from) = match got {
                        Ok(got) => got,
                        Err(err) if matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                        ) => continue,
                        Err(err) => return Err(err),
                    };
                    if from.is_some_and(|from| {
                        (unmap(from.ip()), from.port()) != (unmap(underlay.server.ip()), underlay.server.port())
                    }) {
                        continue;
                    }
                    underlay.bytes.fetch_add(len as u64, Ordering::Relaxed);
                    let Some(raw) = buf.get(..len) else { continue };
                    match parse(&underlay.datagrams.cipher, raw) {
                        Ok(segment) => underlay.dispatch(segment).await?,
                        Err(err) => tracing::trace!(%err, "mieru: dropped a datagram"),
                    }
                }
            }
        }
    }
    .await;
    if let Err(err) = result {
        tracing::debug!(%err, "mieru: udp read failed");
    }
    underlay.close();
}
