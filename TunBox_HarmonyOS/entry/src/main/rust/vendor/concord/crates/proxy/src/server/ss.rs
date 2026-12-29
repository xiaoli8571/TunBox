//! mihomo's shadowsocks listener (`listener/sing_shadowsocks/server.go`), on the vendored
//! crate's TCP server half and Concord's shared in-place UDP codec.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use concord_common::serve::{
    DatagramSeal, DatagramService, InboundCx, Opened, Peer, ServeFuture, StreamService,
};
use concord_common::{
    Address, BoxStream, ClockOffset, InboundKind, PacketBuf, PeekedStream, Stream,
};
use concord_config::listener::SsServer;
use concord_transport::{ObfsMode, wrap_simple_obfs_server};
use shadowsocks::config::{ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::{Context as SsContext, SharedContext};
use shadowsocks::crypto::{CipherCategory, CipherKind};
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::tcprelay::proxy_stream::server::ProxyServerStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::front::AuthFront;
use super::mux::{Mux, MuxServe};
use super::{ServerError, bounded, flows, obfs_mode, user};
use crate::ss::crypto::{SsKey, parse_method};
use crate::ss::udp::wire::{
    self as udp, Cipher2022, EcbKey, Header2022, Legacy, Open2022, PacketIds, Scheme, Seal2022,
};
use crate::ss::window::SlidingWindow;
use crate::util::{invalid_data, lock, unix_secs};

/// sing's `UDPTimeout`, the idle time after which mihomo forgets a UDP session.
const UDP_SESSION_IDLE: Duration = Duration::from_secs(5 * 60);
/// The AEAD-2022 sessions a listener holds; sing-shadowsocks bounds its table by age only.
const MAX_SESSIONS: usize = 16_384;
/// A session unseen this long has sent no packet that would still pass the timestamp
/// check, which takes a stamp up to 30 whole seconds either side of the clock's whole
/// seconds (sing-shadowsocks `shadowaead_2022/service.go:481-482`): a packet that arrived
/// at `t` was stamped by `floor(t) + 30` and passes until just before `floor(t) + 61`.
const REPLAY_WINDOW: Duration = Duration::from_secs(61);

enum Keys {
    One {
        key: Bytes,
        udp: OneUdp,
    },
    /// Legacy AEAD users: nothing in a request names its user, so each key is tried.
    Tried(Vec<(Option<Arc<str>>, Bytes)>),
    /// AEAD-2022 identity headers name the user under the server's PSK.
    Identified {
        psk: Bytes,
        ecb: EcbKey,
        manager: Arc<ServerUserManager>,
    },
}

/// What the one key's datagrams open with beyond the key itself.
enum OneUdp {
    Legacy(Legacy),
    Aes(EcbKey),
    Chacha(Box<Cipher2022>),
}

pub(super) struct Ss {
    kind: CipherKind,
    context: SharedContext,
    keys: Keys,
    simple_obfs: Option<ObfsMode>,
    kept: Arc<Kept>,
    mux: Arc<MuxServe>,
    clock: Arc<ClockOffset>,
}

/// What a listener's server hands to the one a reload builds: the salts its context has
/// seen and its AEAD-2022 UDP sessions with their packet windows.
pub(super) struct Kept {
    context: SharedContext,
    sessions: Mutex<Sessions>,
}

impl Default for Kept {
    fn default() -> Self {
        Kept {
            context: SsContext::new_shared(ServerType::Server),
            sessions: Mutex::default(),
        }
    }
}

/// An AEAD-2022 server installs `clock` for the vendored crate's TCP timestamps and reads
/// it directly for UDP, as mihomo hands `ntp.Now` to its 2022 services (`v1.19.33`
/// `listener/sing_shadowsocks/server.go:79`; `:89` and `:264`, for users, at `fea29264`).
pub(super) fn build(
    server: &SsServer,
    kept: &Arc<Kept>,
    clock: &Arc<ClockOffset>,
) -> Result<Arc<Ss>, ServerError> {
    let kind = parse_method(&server.cipher)?;
    let scheme = Scheme::of(kind);
    if kind.is_aead_2022() {
        let clock = clock.clone();
        shadowsocks::relay::tcprelay::set_clock(Box::new(move || clock.now()));
    }
    let key = |password: &str| -> Result<Bytes, ServerError> {
        Ok(Bytes::copy_from_slice(SsKey::new(kind, password)?.key()))
    };
    let keys = if server.users.is_empty() {
        let raw = key(&server.password)?;
        let invalid = |err: io::Error| ServerError::Invalid(format!("shadowsocks: {err}"));
        let udp = match scheme {
            Scheme::Aes2022 => OneUdp::Aes(EcbKey::new(&raw).map_err(invalid)?),
            Scheme::Chacha2022 => {
                OneUdp::Chacha(Box::new(Cipher2022::new(kind, &raw, 0).map_err(invalid)?))
            }
            Scheme::Legacy(scheme) => OneUdp::Legacy(scheme),
        };
        Keys::One { key: raw, udp }
    } else {
        match kind.category() {
            CipherCategory::Aead if server.password.is_empty() => Keys::Tried(
                server
                    .users
                    .iter()
                    .map(|(name, password)| Ok((user(name), key(password)?)))
                    .collect::<Result<_, ServerError>>()?,
            ),
            CipherCategory::Aead => {
                return Err(ServerError::Invalid(format!(
                    "shadowsocks: password must be empty when users is set for method: {}",
                    server.cipher
                )));
            }
            CipherCategory::Aead2022 if scheme == Scheme::Aes2022 => {
                let mut manager = ServerUserManager::new();
                for (name, password) in &server.users {
                    let entry =
                        ServerUser::with_encoded_key(name.as_str(), password).map_err(|err| {
                            ServerError::Invalid(format!("shadowsocks: user {name}: {err}"))
                        })?;
                    if entry.key().len() != kind.key_len() {
                        return Err(ServerError::Invalid(format!(
                            "shadowsocks: user {name}: invalid key length"
                        )));
                    }
                    manager.add_user(entry);
                }
                let psk = key(&server.password)?;
                let ecb = EcbKey::new(&psk)
                    .map_err(|err| ServerError::Invalid(format!("shadowsocks: {err}")))?;
                Keys::Identified {
                    psk,
                    ecb,
                    manager: Arc::new(manager),
                }
            }
            _ => {
                return Err(ServerError::Invalid(format!(
                    "shadowsocks: users is not supported for method: {}",
                    server.cipher
                )));
            }
        }
    };
    let context = kept.context.clone();
    let simple_obfs = server.simple_obfs.map(obfs_mode);
    Ok(Arc::new(Ss {
        kind,
        context,
        keys,
        simple_obfs,
        kept: kept.clone(),
        mux: MuxServe::new(&server.mux),
        clock: clock.clone(),
    }))
}

impl Ss {
    /// The key whose first length chunk opens, with what the trial read.
    async fn tried(
        &self,
        users: &[(Option<Arc<str>>, Bytes)],
        stream: &mut BoxStream,
    ) -> Option<(Option<Arc<str>>, Bytes, Vec<u8>)> {
        let salt = self.kind.salt_len();
        let mut head = vec![0u8; salt + 2 + self.kind.tag_len()];
        stream.read_exact(&mut head).await.ok()?;
        let (nonce, chunk) = head.split_at(salt);
        users.iter().find_map(|(name, key)| {
            let mut trial = chunk.to_vec();
            let mut cipher = shadowsocks::crypto::v1::Cipher::new(self.kind, key, nonce);
            cipher
                .decrypt_packet(&mut trial)
                .then(|| (name.clone(), key.clone(), head.clone()))
        })
    }

    async fn handshake(
        &self,
        mut stream: BoxStream,
    ) -> Option<(SsStream, Address, Option<Arc<str>>)> {
        let (mut server, named) = match &self.keys {
            Keys::One { key, .. } => (
                ProxyServerStream::from_stream(self.context.clone(), stream, self.kind, key),
                None,
            ),
            Keys::Tried(users) => {
                let (name, key, head) = self.tried(users, &mut stream).await?;
                let replayed: BoxStream = Box::new(PeekedStream::new(head, stream));
                let server =
                    ProxyServerStream::from_stream(self.context.clone(), replayed, self.kind, &key);
                (server, name)
            }
            Keys::Identified { psk, manager, .. } => (
                ProxyServerStream::from_stream_with_user_manager(
                    self.context.clone(),
                    stream,
                    self.kind,
                    psk,
                    Some(manager.clone()),
                ),
                None,
            ),
        };
        let dst = server.handshake().await.ok()?;
        let named = match (&self.keys, server.user_key()) {
            (Keys::Identified { manager, .. }, Some(key)) => manager
                .users_iter()
                .find(|candidate| candidate.key() == key)
                .and_then(|candidate| user(candidate.name())),
            _ => named,
        };
        Some((SsStream(server), from_ss(dst), named))
    }
}

fn from_ss(addr: SsAddress) -> Address {
    match addr {
        SsAddress::SocketAddress(addr) => Address::Socket(addr),
        SsAddress::DomainNameAddress(host, port) => Address::new(&host, port),
    }
}

impl StreamService for Ss {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        let mux = self.mux(&stream);
        Box::pin(self.serve_stream(Box::new(stream), None, peer, cx, mux))
    }
}

impl Ss {
    fn mux(&self, stream: &TcpStream) -> Mux {
        Mux::sing_mux_uot(self.mux.clone()).with_socket(stream)
    }

    /// A request's own user wins over `signed` (`listener/sing_shadowsocks/server.go:320-330`).
    pub(super) async fn serve_stream(
        self: Arc<Self>,
        stream: BoxStream,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) {
        let stream = match self.simple_obfs {
            Some(mode) => wrap_simple_obfs_server(stream, mode),
            None => stream,
        };
        let Some((stream, dst, named)) = bounded(self.handshake(stream)).await else {
            return;
        };
        let inbound = cx.inbound(InboundKind::Shadowsocks, peer.local, named.or(signed));
        flows::tcp(Box::new(stream), dst, inbound, peer, &cx, &mux);
    }
}

pub(super) struct Shadowed(pub(super) AuthFront, pub(super) Arc<Ss>);

impl StreamService for Shadowed {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        let ss = self.1.clone();
        let mux = ss.mux(&stream);
        self.0
            .serve(stream, peer.src, cx, move |stream, signed, cx| {
                ss.serve_stream(stream, signed, peer, cx, mux)
            })
    }
}

struct SsStream(ProxyServerStream<BoxStream>);

impl AsyncRead for SsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The cipher hides what the stream beneath could hand out.
impl Stream for SsStream {
    concord_common::stream_policy!(default: all);
}

/// A client's AEAD-2022 session as the server answers it: the server's own session id and
/// packet counter, its cached directional ciphers under the key the client's packets opened
/// with, and the client's packet ids it accepted, each once (SIP022;
/// metacubex/sing-shadowsocks `v0.2.14` `shadowaead_2022/service.go:449`, `:463`).
struct Session {
    conn: u64,
    client_session_id: u64,
    server_session_id: u64,
    packet_id: AtomicU64,
    client_cipher: Option<Arc<Cipher2022>>,
    server_seal: Seal2022,
    clock: Arc<ClockOffset>,
    received: Mutex<SlidingWindow>,
}

impl Session {
    fn check(&self, packet_id: u64) -> bool {
        lock(&self.received).check(packet_id)
    }

    fn receive(&self, packet_id: u64) -> bool {
        let mut received = lock(&self.received);
        let fresh = received.check(packet_id);
        if fresh {
            received.add(packet_id);
        }
        fresh
    }
}

/// A session's id with the cipher and the key its packets opened with, so two users or two
/// ciphers never share a session. The client's address is not part of it: a session keeps
/// its packet window wherever its packets come from, as sing-shadowsocks keys its sessions
/// by id (`shadowaead_2022/service.go:57`, `:429`).
type SessionKey = (u64, CipherKind, Bytes);

/// When a session was last seen, made unique by a count.
type Seen = (Instant, u64);

#[derive(Default)]
struct Sessions {
    by_id: HashMap<SessionKey, (Arc<Session>, Seen)>,
    by_seen: BTreeMap<Seen, SessionKey>,
    count: u64,
}

impl Sessions {
    fn get(&self, id: &SessionKey, now: Instant) -> Option<Arc<Session>> {
        self.by_id
            .get(id)
            .filter(|(_, (seen, _))| now.saturating_duration_since(*seen) < UDP_SESSION_IDLE)
            .map(|(session, _)| session.clone())
    }

    /// The session `id` names, seen at `now`. A new one takes a full table's place only
    /// from a session past the replay window; with none, it is refused, so no session's
    /// packets can be replayed into a new session under its id.
    fn touch(
        &mut self,
        id: SessionKey,
        now: Instant,
        make: impl FnOnce() -> Option<Arc<Session>>,
    ) -> Option<Arc<Session>> {
        self.forget_unseen_for(UDP_SESSION_IDLE, now);
        self.count += 1;
        let seen = (now, self.count);
        if let Some((session, at)) = self.by_id.get_mut(&id) {
            self.by_seen.remove(at);
            *at = seen;
            let session = session.clone();
            self.by_seen.insert(seen, id);
            return Some(session);
        }
        if self.by_id.len() >= MAX_SESSIONS {
            let (&(oldest, _), _) = self.by_seen.first_key_value()?;
            if now.duration_since(oldest) < REPLAY_WINDOW {
                return None;
            }
            self.forget_oldest();
        }
        let session = make()?;
        self.by_id.insert(id.clone(), (session.clone(), seen));
        self.by_seen.insert(seen, id);
        Some(session)
    }

    fn forget_unseen_for(&mut self, idle: Duration, now: Instant) {
        while self
            .by_seen
            .first_key_value()
            .is_some_and(|(&(seen, _), _)| now.duration_since(seen) >= idle)
        {
            self.forget_oldest();
        }
    }

    fn forget_oldest(&mut self) {
        if let Some((_, id)) = self.by_seen.pop_first() {
            self.by_id.remove(&id);
        }
    }
}

/// Replies under a key with no session state: the legacy ciphers and `none`.
struct Stateless {
    kind: CipherKind,
    scheme: Legacy,
    key: Bytes,
}

impl DatagramSeal for Stateless {
    fn seal(&self, payload: &[u8], from: &Address) -> io::Result<PacketBuf> {
        udp::seal_stateless(self.kind, self.scheme, &self.key, payload, from)
    }
}

/// Takes a client packet's identity header out, leaving the header block ahead of the body, and
/// returns the hash of the user whose key seals that body.
fn take_identity(ecb: &EcbKey, pkt: &mut PacketBuf) -> Option<[u8; 16]> {
    let lead = pkt.as_mut_slice().get_mut(..32)?;
    let (head, identity) = lead.split_at_mut(16);
    let mut ids: [u8; 16] = (&*head).try_into().ok()?;
    ecb.decrypt(&mut ids).ok()?;
    ecb.decrypt(identity).ok()?;
    let mut hash: [u8; 16] = (&*identity).try_into().ok()?;
    for (byte, id) in hash.iter_mut().zip(ids) {
        *byte ^= id;
    }
    lead.copy_within(..16, 16);
    pkt.consume(16);
    Some(hash)
}

fn normalize_dst(dst: Address) -> Address {
    match dst {
        Address::Domain(host, port) => Address::new(&host, port),
        Address::Socket(_) => dst,
    }
}

impl DatagramSeal for Session {
    fn seal(&self, payload: &[u8], from: &Address) -> io::Result<PacketBuf> {
        let ids = PacketIds {
            session: self.server_session_id,
            packet: self.packet_id.fetch_add(1, Ordering::Relaxed),
        };
        let now = unix_secs(self.clock.now());
        udp::seal_server_2022(
            &self.server_seal,
            ids,
            self.client_session_id,
            now,
            payload,
            from,
        )
    }
}

/// The datagram side of a shadowsocks listener.
pub(super) struct SsDatagrams(pub(super) Arc<Ss>);

impl DatagramService for SsDatagrams {
    fn open(&self, packet: &mut PacketBuf, _client: SocketAddr) -> Option<Opened> {
        let times = || (unix_secs(self.0.clock.now()), Instant::now());
        self.open_at(packet, times)
    }
}

impl SsDatagrams {
    /// A packet under a key with no session state.
    fn stateless(
        &self,
        scheme: Legacy,
        key: Bytes,
        name: Option<Arc<str>>,
        dst: Address,
    ) -> Opened {
        let ss = &self.0;
        Opened {
            dst: normalize_dst(dst),
            user: name,
            seal: Arc::new(Stateless {
                kind: ss.kind,
                scheme,
                key,
            }),
            conn: 0,
        }
    }

    fn open_at(
        &self,
        packet: &mut PacketBuf,
        times: impl Fn() -> (u64, Instant),
    ) -> Option<Opened> {
        let ss = &self.0;
        let params = |now| Open2022 {
            kind: ss.kind,
            now,
            expected: Header2022::Client,
        };
        let (opened, client, key, name, idle_now) = match &ss.keys {
            Keys::One {
                key,
                udp: OneUdp::Legacy(scheme),
            } => {
                let dst = udp::open_stateless(ss.kind, *scheme, key, packet).ok()?;
                return Some(self.stateless(*scheme, key.clone(), None, dst));
            }
            Keys::Tried(users) => {
                return users.iter().find_map(|(name, key)| {
                    let mut trial = PacketBuf::from_slice(packet.as_slice());
                    let dst = udp::open_stateless(ss.kind, Legacy::Aead, key, &mut trial).ok()?;
                    *packet = trial;
                    Some(self.stateless(Legacy::Aead, key.clone(), name.clone(), dst))
                });
            }
            Keys::One {
                key,
                udp: OneUdp::Aes(ecb),
            } => {
                let (now, idle_now) = times();
                let (opened, cipher, key) = udp::open_2022_aes(&params(now), ecb, packet, |ids| {
                    Ok((key.clone(), self.cached_cipher(ids, key, idle_now)?))
                })
                .ok()?;
                (opened, Some(cipher), key, None, idle_now)
            }
            Keys::One {
                key,
                udp: OneUdp::Chacha(cipher),
            } => {
                let (now, idle_now) = times();
                let opened = udp::open_2022_chacha(&params(now), cipher, packet).ok()?;
                (opened, None, key.clone(), None, idle_now)
            }
            Keys::Identified { ecb, manager, .. } => {
                let (now, idle_now) = times();
                let hash = take_identity(ecb, packet)?;
                let mut name = None;
                let (opened, cipher, key) = udp::open_2022_aes(&params(now), ecb, packet, |ids| {
                    let found = manager
                        .clone_user_by_hash(&hash)
                        .ok_or_else(|| invalid_data("invalid user"))?;
                    let key = Bytes::copy_from_slice(found.key());
                    let cached = self.cached_cipher(ids, &key, idle_now)?;
                    name = user(found.name());
                    Ok((key, cached))
                })
                .ok()?;
                (opened, Some(cipher), key, name, idle_now)
            }
        };
        let Some(session) = self.session(opened.ids.session, key, client, idle_now) else {
            tracing::debug!("shadowsocks: no room for a new UDP session");
            return None;
        };
        if !session.receive(opened.ids.packet) {
            return None;
        }
        let conn = session.conn;
        Some(Opened {
            dst: normalize_dst(opened.dst),
            user: name,
            seal: session,
            conn,
        })
    }

    fn cached_cipher(
        &self,
        ids: PacketIds,
        key: &Bytes,
        now: Instant,
    ) -> io::Result<Option<Arc<Cipher2022>>> {
        let session = {
            let id = (ids.session, self.0.kind, key.clone());
            lock(&self.0.kept.sessions).get(&id, now)
        };
        match session {
            Some(session) if !session.check(ids.packet) => {
                Err(invalid_data("packet id not unique"))
            }
            Some(session) => Ok(session.client_cipher.clone()),
            None => Ok(None),
        }
    }

    fn session(
        &self,
        client_session_id: u64,
        key: Bytes,
        client_cipher: Option<Arc<Cipher2022>>,
        now: Instant,
    ) -> Option<Arc<Session>> {
        let ss = &self.0;
        let id = (client_session_id, ss.kind, key.clone());
        lock(&ss.kept.sessions).touch(id, now, || {
            let server_session_id = rand::random();
            let server_seal = match &client_cipher {
                Some(_) => Seal2022::aes(ss.kind, &key, server_session_id, &[]),
                None => Seal2022::chacha(ss.kind, &key, server_session_id),
            }
            .ok()?;
            Some(Arc::new(Session {
                conn: concord_common::next_conn(),
                client_session_id,
                server_session_id,
                packet_id: AtomicU64::new(1),
                client_cipher,
                server_seal,
                clock: ss.clock.clone(),
                received: Mutex::default(),
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use shadowsocks::relay::udprelay::crypto_io::decrypt_server_payload;
    use shadowsocks::relay::udprelay::options::UdpSocketControlData;

    use super::*;
    use crate::ss::udp::vendor_test;

    const CIPHER: &str = "2022-blake3-aes-128-gcm";
    const IPSK: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
    const ALICE: &str = "AgICAgICAgICAgICAgICAg==";
    const BOB: &str = "AwMDAwMDAwMDAwMDAwMDAw==";

    const WIDE: &str = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";

    fn key_of(cipher: &str, password: &str) -> Bytes {
        let kind = parse_method(cipher).unwrap();
        Bytes::copy_from_slice(SsKey::new(kind, password).unwrap().key())
    }

    fn key(password: &str) -> Bytes {
        key_of(CIPHER, password)
    }

    fn server(users: &[(&str, &str)], kept: &Arc<Kept>) -> SsDatagrams {
        server_of(CIPHER, IPSK, users, kept)
    }

    fn server_of(
        cipher: &str,
        password: &str,
        users: &[(&str, &str)],
        kept: &Arc<Kept>,
    ) -> SsDatagrams {
        let mut def = SsServer {
            cipher: cipher.into(),
            password: password.into(),
            users: Default::default(),
            udp: true,
            simple_obfs: None,
            security: None,
            mux: Default::default(),
        };
        for (name, password) in users {
            def.users.insert((*name).into(), (*password).into());
        }
        SsDatagrams(build(&def, kept, &Arc::default()).unwrap())
    }

    fn packet(password: &str, identities: &[Bytes], packet_id: u64) -> PacketBuf {
        packet_of(CIPHER, password, identities, packet_id)
    }

    fn packet_of(cipher: &str, password: &str, identities: &[Bytes], packet_id: u64) -> PacketBuf {
        let context = SsContext::new_shared(ServerType::Local);
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 7;
        control.packet_id = packet_id;
        let out = vendor_test::encrypt_client(
            &context,
            parse_method(cipher).unwrap(),
            &key_of(cipher, password),
            &SsAddress::SocketAddress("1.1.1.1:53".parse().unwrap()),
            &control,
            identities,
            b"query",
        );
        PacketBuf::from_slice(&out)
    }

    fn client() -> SocketAddr {
        "127.0.0.1:5353".parse().unwrap()
    }

    /// One round from the outbound, every datagram opened by this server.
    #[allow(clippy::disallowed_methods, reason = "a loopback server socket")]
    async fn round_is_opened(cipher: &str, password: &str) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbound = crate::testing::outbound(&serde_json::json!({
            "name": "s", "type": "ss", "server": "127.0.0.1",
            "port": socket.local_addr().unwrap().port(),
            "cipher": cipher, "password": password, "udp": true,
        }));
        let env = crate::testing::test_env();
        let cx = concord_common::DialCx::new(&env, concord_common::Initiator::Direct, None);
        let dst: SocketAddr = "203.0.113.9:53".parse().unwrap();
        let session = outbound
            .associate(&cx, &Address::Socket(dst))
            .await
            .unwrap();
        let payloads: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 100]).collect();

        let sends = crate::testing::send_round(&*session, &payloads, dst).await;

        let batched = concord_platform::UdpBatch::SENDS_CONNECTED;
        assert_eq!(sends, if batched { 1 } else { payloads.len() }, "{cipher}");
        let server = server_of(cipher, password, &[], &Arc::default());
        let mut got = [0u8; 2048];
        for payload in &payloads {
            let n = socket.recv(&mut got).await.unwrap();
            let mut packet = PacketBuf::from_slice(&got[..n]);
            let opened = server.open(&mut packet, client()).expect(cipher);
            assert_eq!(opened.dst, Address::Socket(dst), "{cipher}");
            assert_eq!(packet.as_slice(), payload, "{cipher}");
        }
    }

    #[tokio::test]
    async fn a_round_of_datagrams_is_opened_by_the_server_under_every_framing() {
        let framings = [
            ("none", "password"),
            ("aes-128-gcm", "password"),
            ("aes-128-cfb", "password"),
            (CIPHER, IPSK),
            ("2022-blake3-chacha20-poly1305", WIDE),
        ];
        for (cipher, password) in framings {
            let round = round_is_opened(cipher, password);
            tokio::time::timeout(std::time::Duration::from_secs(10), round)
                .await
                .expect(cipher);
        }
    }

    #[test]
    fn an_aead_2022_packet_id_passes_once_and_still_after_a_reload() {
        let kept = Arc::default();
        let first = server(&[], &kept);
        for (id, fresh) in [(1, true), (1, false), (3, true), (2, true), (3, false)] {
            let opened = first.open(&mut packet(IPSK, &[], id), client());
            assert_eq!(opened.is_some(), fresh, "packet {id}");
        }
        let reloaded = server(&[], &kept);
        assert!(reloaded.open(&mut packet(IPSK, &[], 2), client()).is_none());
        assert!(reloaded.open(&mut packet(IPSK, &[], 4), client()).is_some());
    }

    #[test]
    fn two_users_behind_one_address_and_session_id_get_their_own_sessions() {
        let ss = server(&[("alice", ALICE), ("bob", BOB)], &Arc::default());
        let context = SsContext::new_shared(ServerType::Local);
        for (name, password) in [("alice", ALICE), ("bob", BOB)] {
            let mut sent = packet(password, &[key(IPSK)], 1);
            let opened = ss.open(&mut sent, client()).expect(name);
            assert_eq!(opened.user.as_deref(), Some(name));
            let reply = opened
                .seal
                .seal(b"answer", &Address::Socket("1.1.1.1:53".parse().unwrap()))
                .unwrap();
            let mut reply = reply.as_slice().to_vec();
            let kind = parse_method(CIPHER).unwrap();
            let (len, _, _) =
                decrypt_server_payload(&context, kind, &key(password), &mut reply).expect(name);
            assert_eq!(reply.get(..len), Some(&b"answer"[..]));
        }
    }

    #[test]
    fn a_session_is_its_id_wherever_its_packets_come_from() {
        let ss = server(&[], &Arc::default());
        let moved: SocketAddr = "127.0.0.1:6464".parse().unwrap();
        let first = ss.open(&mut packet(IPSK, &[], 1), client()).unwrap();
        assert!(ss.open(&mut packet(IPSK, &[], 1), moved).is_none());
        let roamed = ss.open(&mut packet(IPSK, &[], 2), moved).unwrap();
        assert_ne!(first.conn, 0);
        assert_eq!(roamed.conn, first.conn);
    }

    #[test]
    fn a_cipher_changed_under_the_same_key_seals_with_the_new_cipher() {
        let kept = Arc::default();
        let context = SsContext::new_shared(ServerType::Local);
        let mut conns = Vec::new();
        for cipher in ["2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"] {
            let ss = server_of(cipher, WIDE, &[], &kept);
            let opened = ss
                .open(&mut packet_of(cipher, WIDE, &[], 1), client())
                .expect(cipher);
            conns.push(opened.conn);
            let reply = opened
                .seal
                .seal(b"answer", &Address::Socket("1.1.1.1:53".parse().unwrap()))
                .unwrap();
            let mut reply = reply.as_slice().to_vec();
            let kind = parse_method(cipher).unwrap();
            decrypt_server_payload(&context, kind, &key_of(cipher, WIDE), &mut reply)
                .expect(cipher);
        }
        assert_ne!(conns[0], conns[1]);
    }

    #[test]
    fn datagrams_that_do_not_open_leave_no_session_and_a_session_keeps_its_cipher() {
        for (cipher, password) in [
            (CIPHER, IPSK),
            ("2022-blake3-chacha20-poly1305", WIDE),
            ("2022-blake3-chacha8-poly1305", WIDE),
        ] {
            let kept = Arc::default();
            let ss = server_of(cipher, password, &[], &kept);
            for _ in 0..1000 {
                let mut junk = PacketBuf::from_slice(&rand::random::<[u8; 96]>());
                assert!(ss.open(&mut junk, client()).is_none());
            }
            assert_eq!(lock(&kept.sessions).by_id.len(), 0, "{cipher}");
        }
        let kept = Arc::default();
        let ss = server(&[], &kept);
        let sealed: Vec<_> = (1..=3)
            .map(|id| packet(IPSK, &[], id).as_slice().to_vec())
            .collect();
        let mut cached_cipher = None;
        for sealed in sealed {
            assert!(
                ss.open(&mut PacketBuf::from_slice(&sealed), client())
                    .is_some()
            );
            let sessions = lock(&kept.sessions);
            assert_eq!(sessions.by_id.len(), 1);
            let current = sessions
                .by_id
                .values()
                .next()
                .unwrap()
                .0
                .client_cipher
                .as_ref()
                .unwrap()
                .clone();
            match &cached_cipher {
                None => cached_cipher = Some(current),
                Some(first) => assert!(Arc::ptr_eq(first, &current)),
            }
        }
    }

    #[test]
    fn a_full_table_takes_a_new_session_only_in_place_of_one_past_the_replay_window() {
        let mut sessions = Sessions::default();
        let start = Instant::now();
        let kind = parse_method(CIPHER).unwrap();
        let raw_key = key(IPSK);
        let clock = Arc::new(ClockOffset::default());
        let make = |id: u64| {
            let raw_key = raw_key.clone();
            let clock = clock.clone();
            move || {
                Some(Arc::new(Session {
                    conn: id,
                    client_session_id: id,
                    server_session_id: 0,
                    packet_id: AtomicU64::new(0),
                    client_cipher: Some(Arc::new(Cipher2022::new(kind, &raw_key, id).unwrap())),
                    server_seal: Seal2022::aes(kind, &raw_key, 0, &[]).unwrap(),
                    clock,
                    received: Mutex::default(),
                }))
            }
        };
        let key = |id: u64| (id, parse_method(CIPHER).unwrap(), Bytes::new());
        let full = MAX_SESSIONS as u64;
        for id in 0..full {
            assert!(sessions.touch(key(id), start, make(id)).is_some());
        }
        let busy = start + REPLAY_WINDOW - Duration::from_secs(1);
        assert!(sessions.touch(key(full), busy, make(full)).is_none());
        assert_eq!(sessions.touch(key(0), busy, make(0)).unwrap().conn, 0);

        let later = start + REPLAY_WINDOW;
        assert!(sessions.touch(key(full), later, make(full)).is_some());
        assert_eq!(sessions.by_id.len(), MAX_SESSIONS);
        assert!(
            sessions.by_id.contains_key(&key(0)),
            "the one seen since stays"
        );
        assert!(
            !sessions.by_id.contains_key(&key(1)),
            "the oldest unseen one goes"
        );

        sessions.touch(key(0), start + UDP_SESSION_IDLE + REPLAY_WINDOW, make(0));
        assert_eq!(sessions.by_id.len(), 1);
        assert_eq!(sessions.by_seen.len(), 1);
    }

    #[test]
    fn client_and_server_round_trip_traditional_and_2022_ciphers() {
        use std::time::SystemTime;

        use crate::dgram::{Encoder, Opener};
        use crate::ss::udp::SsUdp;

        let clock: crate::ctx::Clock = Arc::new(SystemTime::now);
        let dsts = [
            Address::Socket("1.1.1.1:53".parse().unwrap()),
            Address::new("example.test", 443),
        ];

        // Single-key traditional and AEAD-2022 ciphers.
        for (cipher, password) in [
            ("none", ""),
            ("aes-128-gcm", "secret"),
            ("aes-256-gcm", "secret"),
            ("chacha20-ietf-poly1305", "secret"),
            ("aes-256-ctr", "secret"),
            ("2022-blake3-aes-128-gcm", IPSK),
            ("2022-blake3-aes-256-gcm", WIDE),
            ("2022-blake3-chacha20-poly1305", WIDE),
        ] {
            let ss = server_of(cipher, password, &[], &Arc::default());
            let kind = parse_method(cipher).unwrap();
            let client_codec =
                SsUdp::new(kind, &key_of(cipher, password), &[], clock.clone()).unwrap();
            for dst in &dsts {
                let mut pkt = PacketBuf::with_headroom(client_codec.headroom());
                pkt.extend_from_slice(b"ping-udp");
                client_codec.encode(&mut pkt, dst).unwrap();

                let opened = ss.open(&mut pkt, client()).expect(cipher);
                assert_eq!(&opened.dst, dst, "{cipher}");
                assert_eq!(opened.user, None, "{cipher}");
                assert_eq!(pkt.as_slice(), b"ping-udp", "{cipher}");

                let mut reply = opened.seal.seal(b"pong-udp", dst).unwrap();
                let from = client_codec.open(&mut reply).expect(cipher);
                assert_eq!(&from, dst, "{cipher}");
                assert_eq!(reply.as_slice(), b"pong-udp", "{cipher}");
            }
        }

        // Multi-user legacy AEAD (Keys::Tried).
        let tried = server_of(
            "aes-256-gcm",
            "",
            &[("alice", "one"), ("bob", "two")],
            &Arc::default(),
        );
        let kind = parse_method("aes-256-gcm").unwrap();
        for (name, pw) in [("alice", "one"), ("bob", "two")] {
            let client_codec =
                SsUdp::new(kind, &key_of("aes-256-gcm", pw), &[], clock.clone()).unwrap();
            let mut pkt = PacketBuf::with_headroom(client_codec.headroom());
            pkt.extend_from_slice(b"hi-tried");
            client_codec.encode(&mut pkt, &dsts[1]).unwrap();
            let opened = tried.open(&mut pkt, client()).expect(name);
            assert_eq!(opened.user.as_deref(), Some(name));
            assert_eq!(pkt.as_slice(), b"hi-tried");
            let mut reply = opened.seal.seal(b"ok-tried", &dsts[1]).unwrap();
            assert_eq!(client_codec.open(&mut reply).unwrap(), dsts[1]);
            assert_eq!(reply.as_slice(), b"ok-tried");
        }

        // Multi-user AEAD-2022 AES with EIH (128 and 256).
        let wide_alice = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=";
        let wide_bob = "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY=";
        for (cipher, ipsk, alice, bob) in [
            ("2022-blake3-aes-128-gcm", IPSK, ALICE, BOB),
            ("2022-blake3-aes-256-gcm", WIDE, wide_alice, wide_bob),
        ] {
            let ss = server_of(
                cipher,
                ipsk,
                &[("alice", alice), ("bob", bob)],
                &Arc::default(),
            );
            let kind = parse_method(cipher).unwrap();
            for (name, upsk) in [("alice", alice), ("bob", bob)] {
                let client_codec = SsUdp::new(
                    kind,
                    &key_of(cipher, upsk),
                    &[key_of(cipher, ipsk)],
                    clock.clone(),
                )
                .unwrap();
                for dst in &dsts {
                    let mut pkt = PacketBuf::with_headroom(client_codec.headroom());
                    pkt.extend_from_slice(b"hi-eih");
                    client_codec.encode(&mut pkt, dst).unwrap();
                    let opened = ss.open(&mut pkt, client()).expect(name);
                    assert_eq!(opened.user.as_deref(), Some(name));
                    assert_eq!(&opened.dst, dst);
                    assert_eq!(pkt.as_slice(), b"hi-eih");
                    let mut reply = opened.seal.seal(b"ok-eih", dst).unwrap();
                    assert_eq!(client_codec.open(&mut reply).unwrap(), *dst);
                    assert_eq!(reply.as_slice(), b"ok-eih");
                }
            }

            // Unknown EIH user is rejected.
            let stranger_key = key_of(cipher, ipsk);
            let stranger =
                SsUdp::new(kind, &stranger_key, &[key_of(cipher, ipsk)], clock.clone()).unwrap();
            let mut pkt = PacketBuf::with_headroom(stranger.headroom());
            pkt.extend_from_slice(b"nope");
            stranger.encode(&mut pkt, &dsts[0]).unwrap();
            assert!(ss.open(&mut pkt, client()).is_none());
        }
    }

    #[test]
    fn server_rejects_expired_2022_timestamp() {
        use std::time::SystemTime;

        use crate::dgram::Encoder;
        use crate::ss::udp::SsUdp;

        const NOW: u64 = 1_700_000_000;
        let ss = server(&[], &Arc::default());
        let kind = parse_method(CIPHER).unwrap();
        let dst = Address::Socket("1.1.1.1:53".parse().unwrap());
        for (skew, accepted) in [
            (-31i64, false),
            (-30, true),
            (0, true),
            (30, true),
            (31, false),
        ] {
            let stamp = NOW.saturating_add_signed(skew);
            let clock: crate::ctx::Clock =
                Arc::new(move || SystemTime::UNIX_EPOCH + Duration::from_secs(stamp));
            let client_codec = SsUdp::new(kind, &key(IPSK), &[], clock).unwrap();
            let mut pkt = PacketBuf::with_headroom(client_codec.headroom());
            pkt.extend_from_slice(b"stale");
            client_codec.encode(&mut pkt, &dst).unwrap();
            assert_eq!(
                ss.open_at(&mut pkt, || (NOW, Instant::now())).is_some(),
                accepted,
                "skew {skew}"
            );
        }
    }

    #[test]
    fn chacha8_client_and_server_round_trip_with_replay_and_dns_padding() {
        use std::time::SystemTime;

        use crate::dgram::{Encoder, Opener};
        use crate::ss::udp::SsUdp;

        let cipher = "2022-blake3-chacha8-poly1305";
        let kind = parse_method(cipher).unwrap();
        let clock: crate::ctx::Clock = Arc::new(SystemTime::now);
        let kept = Arc::default();
        let ss = server_of(cipher, WIDE, &[], &kept);
        let client_codec = SsUdp::new(kind, &key_of(cipher, WIDE), &[], clock).unwrap();

        for dst in [
            Address::Socket("1.1.1.1:53".parse().unwrap()),
            Address::new("example.test", 443),
        ] {
            let mut pkt = PacketBuf::with_headroom(client_codec.headroom());
            pkt.extend_from_slice(b"chacha8-req");
            client_codec.encode(&mut pkt, &dst).unwrap();
            let replay_copy = pkt.as_slice().to_vec();

            let opened = ss.open(&mut pkt, client()).expect("server opens chacha8");
            assert_eq!(opened.dst, dst);
            assert_eq!(pkt.as_slice(), b"chacha8-req");

            assert!(
                ss.open(&mut PacketBuf::from_slice(&replay_copy), client())
                    .is_none()
            );

            let mut reply = opened.seal.seal(b"chacha8-rep", &dst).unwrap();
            let reply_copy = reply.as_slice().to_vec();
            let from = client_codec.open(&mut reply).expect("client opens chacha8");
            assert_eq!(from, dst);
            assert_eq!(reply.as_slice(), b"chacha8-rep");

            assert!(
                client_codec
                    .open(&mut PacketBuf::from_slice(&reply_copy))
                    .is_err()
            );

            let mut tampered = reply_copy;
            *tampered.last_mut().unwrap() ^= 1;
            assert!(
                client_codec
                    .open(&mut PacketBuf::from_slice(&tampered))
                    .is_err()
            );
        }
        assert_eq!(lock(&kept.sessions).by_id.len(), 1);
    }

    #[test]
    fn a_datagram_cut_anywhere_is_refused_and_the_whole_one_still_opens() {
        use crate::dgram::{Encoder, Opener};
        use crate::ss::udp::SsUdp;

        let clock: crate::ctx::Clock = Arc::new(std::time::SystemTime::now);
        let dst = Address::new("example.test", 443);
        let one_key: [(&str, &str); 3] = [
            (CIPHER, IPSK),
            ("2022-blake3-chacha8-poly1305", WIDE),
            ("aes-128-gcm", "secret"),
        ];
        let mut cases: Vec<_> = one_key
            .iter()
            .map(|&(cipher, password)| {
                let ss = server_of(cipher, password, &[], &Arc::default());
                (cipher, ss, key_of(cipher, password), Vec::new())
            })
            .collect();
        cases.push((
            CIPHER,
            server(&[("alice", ALICE)], &Arc::default()),
            key(ALICE),
            vec![key(IPSK)],
        ));

        for (cipher, ss, user_key, identities) in cases {
            let kind = parse_method(cipher).unwrap();
            let codec = SsUdp::new(kind, &user_key, &identities, clock.clone()).unwrap();
            let mut pkt = PacketBuf::with_headroom(codec.headroom());
            pkt.extend_from_slice(b"ping");
            codec.encode(&mut pkt, &dst).unwrap();
            let request = pkt.as_slice().to_vec();
            for len in 0..request.len() {
                let mut cut = PacketBuf::from_slice(&request[..len]);
                assert!(ss.open(&mut cut, client()).is_none(), "{cipher} {len}");
            }
            let opened = ss.open(&mut pkt, client()).expect(cipher);

            let reply = opened.seal.seal(b"pong", &dst).unwrap().as_slice().to_vec();
            for len in 0..reply.len() {
                let mut cut = PacketBuf::from_slice(&reply[..len]);
                assert!(codec.open(&mut cut).is_err(), "{cipher} {len}");
            }
            let mut whole = PacketBuf::from_slice(&reply);
            assert_eq!(codec.open(&mut whole).expect(cipher), dst);
        }
    }

    #[test]
    fn server_normalizes_domain_ip_literals_equivalently_to_binary_addresses() {
        use std::time::SystemTime;

        use crate::dgram::Encoder;
        use crate::ss::udp::SsUdp;

        let clock: crate::ctx::Clock = Arc::new(SystemTime::now);
        let pairs = [
            (
                Address::Domain("127.0.0.1".into(), 53),
                Address::Socket("127.0.0.1:53".parse().unwrap()),
            ),
            (
                Address::Domain("::1".into(), 53),
                Address::Socket("[::1]:53".parse().unwrap()),
            ),
            (
                Address::Domain("[::1]".into(), 53),
                Address::Socket("[::1]:53".parse().unwrap()),
            ),
            (
                Address::Domain("::ffff:127.0.0.1".into(), 53),
                Address::Socket("127.0.0.1:53".parse().unwrap()),
            ),
            (
                Address::Domain("example.test".into(), 443),
                Address::Domain("example.test".into(), 443),
            ),
        ];

        for (cipher, pass) in [
            ("none", "pw"),
            ("aes-128-gcm", "pw"),
            ("2022-blake3-aes-128-gcm", IPSK),
        ] {
            let ss = server_of(cipher, pass, &[], &Arc::default());
            let kind = parse_method(cipher).unwrap();
            let client_codec = SsUdp::new(kind, &key_of(cipher, pass), &[], clock.clone()).unwrap();
            for (domain_form, expected) in &pairs {
                let mut pkt = PacketBuf::with_headroom(client_codec.headroom());
                pkt.extend_from_slice(b"norm");
                client_codec.encode(&mut pkt, domain_form).unwrap();
                let opened = ss.open(&mut pkt, client()).expect(cipher);
                assert_eq!(&opened.dst, expected, "{cipher} {domain_form:?}");
                assert_eq!(pkt.as_slice(), b"norm");

                let mut bin_pkt = PacketBuf::with_headroom(client_codec.headroom());
                bin_pkt.extend_from_slice(b"norm");
                client_codec.encode(&mut bin_pkt, expected).unwrap();
                let opened_bin = ss.open(&mut bin_pkt, client()).expect(cipher);
                assert_eq!(opened_bin.dst, opened.dst, "{cipher} {expected:?}");
            }
        }
    }

    #[test]
    fn server_2022_reply_counter_starts_at_one() {
        let kept = Arc::default();
        let ss = server(&[], &kept);
        let opened = ss.open(&mut packet(IPSK, &[], 1), client()).unwrap();
        let dst = Address::Socket("1.1.1.1:443".parse().unwrap());
        let ecb = EcbKey::new(&key(IPSK)).unwrap();

        let reply_packet_id = || -> io::Result<u64> {
            let reply = opened.seal.seal(b"ok", &dst)?;
            let mut head = [0u8; 16];
            head.copy_from_slice(&reply.as_slice()[..16]);
            ecb.decrypt(&mut head).unwrap();
            Ok(PacketIds::read(&head).unwrap().packet)
        };

        assert_eq!(reply_packet_id().unwrap(), 1);
        assert_eq!(reply_packet_id().unwrap(), 2);
    }

    #[test]
    fn server_2022_reply_padding_policy_and_zero_fill() {
        use std::time::SystemTime;

        use crate::dgram::Encoder;
        use crate::ss::udp::SsUdp;

        let clock: crate::ctx::Clock = Arc::new(SystemTime::now);
        for (cipher, pass) in [
            ("2022-blake3-aes-128-gcm", IPSK),
            ("2022-blake3-chacha8-poly1305", WIDE),
        ] {
            let kind = parse_method(cipher).unwrap();
            let raw_key = key_of(cipher, pass);
            let ss = server_of(cipher, pass, &[], &Arc::default());
            let client_codec = SsUdp::new(kind, &raw_key, &[], clock.clone()).unwrap();
            let mut req = PacketBuf::with_headroom(client_codec.headroom());
            req.extend_from_slice(b"q");
            client_codec
                .encode(&mut req, &Address::Socket("1.1.1.1:53".parse().unwrap()))
                .unwrap();
            let opened = ss.open(&mut req, client()).expect(cipher);

            let cases = [
                (Address::Socket("1.1.1.1:53".parse().unwrap()), 5usize, true),
                (Address::Socket("1.1.1.1:53".parse().unwrap()), 899, true),
                (Address::Socket("1.1.1.1:53".parse().unwrap()), 900, false),
                (Address::Socket("1.1.1.1:53".parse().unwrap()), 901, false),
                (Address::Socket("1.1.1.1:443".parse().unwrap()), 5, false),
            ];
            for (from, payload_len, expect_padded) in cases {
                let mut dirty = PacketBuf::with_headroom(0);
                dirty.spare_mut().fill(0xaa);
                drop(dirty);

                let payload = vec![0x5au8; payload_len];
                let reply = opened.seal.seal(&payload, &from).unwrap();
                let mut wire = reply.as_slice().to_vec();
                let plain = if Scheme::of(kind) == Scheme::Aes2022 {
                    let (head, body) = wire.split_at_mut(16);
                    EcbKey::new(&raw_key).unwrap().decrypt(head).unwrap();
                    let ids = PacketIds::read(head).unwrap();
                    let dec = Cipher2022::new(kind, &raw_key, ids.session).unwrap();
                    assert!(dec.decrypt_packet(&head[4..16], body));
                    body[..body.len() - kind.tag_len()].to_vec()
                } else {
                    let (nonce, body) = wire.split_at_mut(udp::NONCE_2022);
                    let dec = Cipher2022::new(kind, &raw_key, 0).unwrap();
                    assert!(dec.decrypt_packet(nonce, body));
                    body[16..body.len() - kind.tag_len()].to_vec()
                };
                assert_eq!(plain[0], udp::TYPE_SERVER, "{cipher}");
                let pad_len = usize::from(u16::from_be_bytes([plain[17], plain[18]]));
                if expect_padded {
                    assert!(
                        (1..=udp::MAX_DNS_PADDING - payload_len).contains(&pad_len),
                        "{cipher} len={payload_len} pad={pad_len}"
                    );
                    assert!(
                        plain[19..19 + pad_len].iter().all(|&b| b == 0),
                        "{cipher} non-zero padding"
                    );
                } else {
                    assert_eq!(pad_len, 0, "{cipher} {from:?} len={payload_len}");
                }
            }
        }
    }

    #[test]
    fn existing_aes_server_session_ignores_bad_tag_higher_packet_id() {
        let kept = Arc::default();
        let ss = server(&[], &kept);

        assert!(ss.open(&mut packet(IPSK, &[], 5), client()).is_some());
        let first_cipher = {
            let table = lock(&kept.sessions);
            assert_eq!(table.by_id.len(), 1);
            table
                .by_id
                .values()
                .next()
                .unwrap()
                .0
                .client_cipher
                .clone()
                .unwrap()
        };

        for higher in [50u64, 10_000] {
            let mut forged = packet(IPSK, &[], higher);
            *forged.as_mut_slice().last_mut().unwrap() ^= 1;
            assert!(ss.open(&mut forged, client()).is_none());
        }

        for lower in [6u64, 4, 50] {
            let opened = ss
                .open(&mut packet(IPSK, &[], lower), client())
                .unwrap_or_else(|| panic!("packet id {lower} should still open"));
            assert_eq!(opened.dst, Address::Socket("1.1.1.1:53".parse().unwrap()));
        }
        let table = lock(&kept.sessions);
        assert_eq!(table.by_id.len(), 1);
        assert!(Arc::ptr_eq(
            &first_cipher,
            table
                .by_id
                .values()
                .next()
                .unwrap()
                .0
                .client_cipher
                .as_ref()
                .unwrap()
        ));
    }

    #[test]
    fn aes_2022_inbound_pre_lookup_ignores_idle_expired_session() {
        const NOW: u64 = 1_700_000_000;
        let kind = parse_method(CIPHER).unwrap();
        let raw_key = key(IPSK);
        let kept = Arc::default();
        let ss = server(&[], &kept);
        let t0 = Instant::now();
        let dst = Address::Socket("1.1.1.1:53".parse().unwrap());

        let make_client_pkt = |packet_id: u64| {
            let ecb = EcbKey::new(&raw_key).unwrap();
            let cipher = Cipher2022::new(kind, &raw_key, 7).unwrap();
            let ids = PacketIds {
                session: 7,
                packet: packet_id,
            };
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(&ids.session.to_be_bytes());
            header[8..].copy_from_slice(&ids.packet.to_be_bytes());
            let mut plain = Vec::new();
            plain.push(udp::TYPE_CLIENT);
            plain.extend_from_slice(&NOW.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes());
            let mut addr_buf = [0u8; 16];
            let addr_len = crate::addr_codec::SOCKS.len(&dst);
            crate::addr_codec::SOCKS
                .write_into(&dst, &mut addr_buf[..addr_len])
                .unwrap();
            plain.extend_from_slice(&addr_buf[..addr_len]);
            plain.extend_from_slice(b"idle");
            plain.resize(plain.len() + kind.tag_len(), 0);
            cipher.encrypt_packet(&header[4..16], &mut plain);
            ecb.encrypt(&mut header).unwrap();
            let mut wire = Vec::with_capacity(16 + plain.len());
            wire.extend_from_slice(&header);
            wire.extend_from_slice(&plain);
            PacketBuf::from_slice(&wire)
        };

        let first = ss
            .open_at(&mut make_client_pkt(5), || (NOW, t0))
            .expect("establish session");
        let old_conn = first.conn;
        assert!(
            ss.open_at(&mut make_client_pkt(10_000), || (NOW, t0))
                .is_some()
        );

        let before_expiry = t0 + UDP_SESSION_IDLE - Duration::from_secs(1);
        assert!(
            ss.open_at(&mut make_client_pkt(50), || (NOW, before_expiry))
                .is_none()
        );

        let at_expiry = t0 + UDP_SESSION_IDLE;
        let mut bad = make_client_pkt(50);
        *bad.as_mut_slice().last_mut().unwrap() ^= 1;
        assert!(ss.open_at(&mut bad, || (NOW, at_expiry)).is_none());
        assert_eq!(lock(&kept.sessions).by_id.len(), 1);
        assert_eq!(
            lock(&kept.sessions).by_id.values().next().unwrap().0.conn,
            old_conn
        );

        let renewed = ss
            .open_at(&mut make_client_pkt(50), || (NOW, at_expiry))
            .expect("expired session must not block fresh packet");
        assert_ne!(renewed.conn, old_conn);
        assert_eq!(renewed.dst, dst);
        assert_eq!(lock(&kept.sessions).by_id.len(), 1);
    }
}
