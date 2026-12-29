#[cfg(test)]
pub(crate) mod vendor_test;
pub(crate) mod wire;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_common::{Address, PacketBuf};
use rand::RngExt;
use shadowsocks::crypto::CipherKind;

use self::wire::{
    Cipher2022, Header2022, Legacy, MAX_SALT, NONCE_2022, Open2022, PacketIds, Scheme, Seal2022,
    dns_padding, open_2022_aes, open_2022_chacha, open_stateless, seal_2022_envelope, seal_legacy,
    write_2022_header,
};
#[cfg(test)]
use self::wire::{TYPE_CLIENT, TYPE_SERVER};
use super::window::SlidingWindow;
use crate::addr_codec::{MAX_ADDR_LEN, SOCKS};
use crate::ctx::Clock;
use crate::dgram::{Encoder, Opener};
use crate::util::{invalid_data, unix_secs};

/// A new server session replaces the current one only once the previous has been silent this long.
const SERVER_SESSION_SECS: u64 = 60;

struct Session2022 {
    id: u64,
    packet: AtomicU64,
    seal: Seal2022,
    server: Mutex<ServerSessions>,
}

struct ServerSession {
    id: u64,
    window: SlidingWindow,
    /// `None` for the ChaCha ciphers, which seal every session with the key itself.
    cipher: Option<Arc<Cipher2022>>,
}

/// The server session replies come from and the one before it, as sing-shadowsocks2 keeps
/// them (`shadowaead_2022/method.go:539-547`, `:589-608`). A session is taken on only after
/// one of its packets passed every check.
#[derive(Default)]
struct ServerSessions {
    current: Option<ServerSession>,
    previous: Option<ServerSession>,
    previous_seen: u64,
}

impl ServerSessions {
    fn get(&self, id: u64) -> Option<&ServerSession> {
        [&self.current, &self.previous]
            .into_iter()
            .flatten()
            .find(|session| session.id == id)
    }

    fn checked(&self, ids: PacketIds) -> io::Result<Option<&ServerSession>> {
        match self.get(ids.session) {
            Some(session) if !session.window.check(ids.packet) => {
                Err(invalid_data("packet id not unique"))
            }
            session => Ok(session),
        }
    }

    fn accept(
        &mut self,
        ids: PacketIds,
        cipher: Option<Arc<Cipher2022>>,
        now: u64,
    ) -> io::Result<()> {
        if let Some(current) = self.current.as_mut().filter(|s| s.id == ids.session) {
            current.window.add(ids.packet);
            return Ok(());
        }
        if let Some(previous) = self.previous.as_mut().filter(|s| s.id == ids.session) {
            previous.window.add(ids.packet);
            self.previous_seen = now;
            return Ok(());
        }
        if self.current.is_some() {
            if now.saturating_sub(self.previous_seen) < SERVER_SESSION_SECS {
                return Err(invalid_data("too many server sessions"));
            }
            self.previous = self.current.take();
            self.previous_seen = now;
        }
        let mut window = SlidingWindow::default();
        window.add(ids.packet);
        self.current = Some(ServerSession {
            id: ids.session,
            window,
            cipher,
        });
        Ok(())
    }
}

pub(crate) struct SsUdp {
    kind: CipherKind,
    key: Box<[u8]>,
    mode: Mode,
    clock: Clock,
}

enum Mode {
    Legacy(Legacy),
    Session(Box<Session2022>),
}

impl Mode {
    fn session(seal: impl FnOnce(u64) -> io::Result<Seal2022>) -> io::Result<Self> {
        let id: u64 = rand::rng().random();
        Ok(Mode::Session(Box::new(Session2022 {
            id,
            packet: AtomicU64::new(0),
            seal: seal(id)?,
            server: Mutex::new(ServerSessions::default()),
        })))
    }
}

impl SsUdp {
    pub(crate) fn new(
        kind: CipherKind,
        key: &[u8],
        ipsks: &[bytes::Bytes],
        clock: Clock,
    ) -> io::Result<Self> {
        let mode = match Scheme::of(kind) {
            Scheme::Legacy(scheme) => Mode::Legacy(scheme),
            Scheme::Aes2022 => Mode::session(|id| Seal2022::aes(kind, key, id, ipsks))?,
            Scheme::Chacha2022 => Mode::session(|id| Seal2022::chacha(kind, key, id))?,
        };
        Ok(SsUdp {
            kind,
            key: key.into(),
            mode,
            clock,
        })
    }

    fn now(&self) -> u64 {
        unix_secs((self.clock)())
    }

    fn seal_2022(
        &self,
        pkt: &mut PacketBuf,
        dst: &Address,
        session: &Session2022,
    ) -> io::Result<()> {
        let packet = session.packet.fetch_add(1, Ordering::Relaxed);
        let padding = dns_padding(dst, pkt.len());
        write_2022_header(pkt, dst, self.now(), Header2022::Client, padding)?;
        let ids = PacketIds {
            session: session.id,
            packet,
        };
        seal_2022_envelope(ids, &session.seal, pkt)
    }

    fn open_2022(&self, pkt: &mut PacketBuf, session: &Session2022) -> io::Result<Address> {
        let now = self.now();
        let params = Open2022 {
            kind: self.kind,
            now,
            expected: Header2022::Server {
                client_session: session.id,
            },
        };
        // An AES packet's id is checked before its body is opened, so the table stays
        // locked across both; a ChaCha packet's id is inside the body.
        let (opened, cipher, mut servers) = match &session.seal {
            Seal2022::Aes { header, .. } => {
                let servers = lock(&session.server);
                let (opened, cipher, _) = open_2022_aes(&params, header, pkt, |ids| {
                    let cached = servers.checked(ids)?.and_then(|s| s.cipher.clone());
                    Ok((&self.key, cached))
                })?;
                (opened, Some(cipher), servers)
            }
            Seal2022::Chacha(cipher) => {
                let opened = open_2022_chacha(&params, cipher, pkt)?;
                let servers = lock(&session.server);
                servers.checked(opened.ids)?;
                (opened, None, servers)
            }
        };
        servers.accept(opened.ids, cipher, now)?;
        Ok(opened.dst)
    }
}

impl Encoder for SsUdp {
    fn headroom(&self) -> usize {
        let envelope = match &self.mode {
            Mode::Session(session) => session.seal.headroom().1,
            Mode::Legacy(_) => NONCE_2022 + 16,
        };
        envelope + 11 + MAX_ADDR_LEN + MAX_SALT
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        match &self.mode {
            Mode::Legacy(scheme) => seal_legacy(self.kind, *scheme, &self.key, pkt, dst),
            Mode::Session(session) => self.seal_2022(pkt, dst, session),
        }
    }

    fn prefix(&self, dst: &Address, head: &mut [u8]) -> Option<io::Result<usize>> {
        matches!(self.mode, Mode::Legacy(Legacy::Plain)).then(|| SOCKS.write_into(dst, head))
    }
}

impl Opener for SsUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        match &self.mode {
            Mode::Legacy(scheme) => open_stateless(self.kind, *scheme, &self.key, pkt),
            Mode::Session(session) => self.open_2022(pkt, session),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::wire::seal_addr;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::wire::{EcbKey, MAX_DNS_PADDING};
    use super::*;

    fn session_of(codec: &SsUdp) -> &Session2022 {
        let Mode::Session(session) = &codec.mode else {
            panic!("not a 2022 codec")
        };
        session
    }

    fn body_of(seal: &Seal2022) -> &Cipher2022 {
        let (Seal2022::Aes { body, .. } | Seal2022::Chacha(body)) = seal;
        body
    }

    fn clock() -> Clock {
        Arc::new(SystemTime::now)
    }

    fn at(secs: &Arc<AtomicU64>) -> Clock {
        let secs = secs.clone();
        Arc::new(move || UNIX_EPOCH + Duration::from_secs(secs.load(Ordering::Relaxed)))
    }

    /// A reply as a Shadowsocks 2022 server seals it in server session `server`.
    fn from_server(codec: &SsUdp, server: u64, packet: u64) -> Vec<u8> {
        let session = session_of(codec);
        let tag = codec.kind.tag_len();
        let mut pkt = PacketBuf::with_headroom(codec.headroom());
        pkt.extend_from_slice(b"answer");
        seal_addr(&mut pkt, &Address::new("203.0.113.5", 53)).unwrap();
        pkt.prepend(2).fill(0);
        pkt.prepend(8).copy_from_slice(&session.id.to_be_bytes());
        pkt.prepend(8).copy_from_slice(&codec.now().to_be_bytes());
        pkt.prepend(1).fill(TYPE_SERVER);
        let mut ids = [0u8; 16];
        ids[..8].copy_from_slice(&server.to_be_bytes());
        ids[8..].copy_from_slice(&packet.to_be_bytes());
        if matches!(session.seal, Seal2022::Chacha(_)) {
            pkt.prepend(16).copy_from_slice(&ids);
            pkt.advance(tag);
            let mut nonce = [0u8; NONCE_2022];
            rand::rng().fill(&mut nonce);
            body_of(&session.seal).encrypt_packet(&nonce, pkt.as_mut_slice());
            pkt.prepend(NONCE_2022).copy_from_slice(&nonce);
        } else {
            pkt.advance(tag);
            Cipher2022::new(codec.kind, &codec.key, server)
                .unwrap()
                .encrypt_packet(&ids[4..], pkt.as_mut_slice());
            EcbKey::new(&codec.key).unwrap().encrypt(&mut ids).unwrap();
            pkt.prepend(16).copy_from_slice(&ids);
        }
        pkt.as_slice().to_vec()
    }

    #[test]
    fn a_client_reserves_its_prefix_and_sixteen_more_per_identity_key() {
        for (kind, ipsks, headroom) in [
            (AES, 0, 342),
            (AES, 1, 358),
            (AES, 2, 374),
            (CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305, 0, 342),
            (CipherKind::AES_128_GCM, 0, 342),
            (CipherKind::NONE, 0, 342),
        ] {
            let keys = vec![bytes::Bytes::from(key_for(kind)); ipsks];
            let codec = SsUdp::new(kind, &key_for(kind), &keys, clock()).unwrap();
            assert_eq!(codec.headroom(), headroom, "{kind} {ipsks}");
        }
    }

    fn open(codec: &SsUdp, bytes: &[u8]) -> io::Result<Address> {
        codec.open(&mut PacketBuf::from_slice(bytes))
    }

    const AES: CipherKind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;

    #[test]
    fn a_replayed_server_packet_is_dropped() {
        for kind in [
            AES,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305,
        ] {
            let codec = SsUdp::new(kind, &key_for(kind), &[], clock()).unwrap();
            let first = from_server(&codec, 1, 0);
            assert!(open(&codec, &first).is_ok());
            assert!(open(&codec, &first).is_err());
            assert!(open(&codec, &from_server(&codec, 1, 1)).is_ok());
        }
    }

    #[test]
    fn chacha8_rejects_bad_key_length_and_tampered_packet() {
        let kind = CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305;
        assert!(SsUdp::new(kind, &[7u8; 16], &[], clock()).is_err());
        let codec = SsUdp::new(kind, &key_for(kind), &[], clock()).unwrap();
        let mut packet = from_server(&codec, 1, 0);
        *packet.last_mut().unwrap() ^= 1;
        assert!(open(&codec, &packet).is_err());
    }

    #[test]
    fn a_third_server_session_within_a_minute_is_refused() {
        let secs = Arc::new(AtomicU64::new(1_000_000));
        let codec = SsUdp::new(AES, &key_for(AES), &[], at(&secs)).unwrap();
        assert!(open(&codec, &from_server(&codec, 1, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 2, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 1, 1)).is_ok());
        assert!(open(&codec, &from_server(&codec, 3, 0)).is_err());
        secs.fetch_add(60, Ordering::Relaxed);
        assert!(open(&codec, &from_server(&codec, 3, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 2, 1)).is_ok());
        assert!(open(&codec, &from_server(&codec, 1, 2)).is_err());
    }

    #[test]
    fn a_packet_that_fails_does_not_take_a_server_session_slot() {
        let codec = SsUdp::new(AES, &key_for(AES), &[], clock()).unwrap();
        assert!(open(&codec, &from_server(&codec, 1, 0)).is_ok());
        let mut forged = from_server(&codec, 2, 0);
        *forged.last_mut().unwrap() ^= 1;
        assert!(open(&codec, &forged).is_err());
        assert!(open(&codec, &from_server(&codec, 3, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 1, 1)).is_ok());
    }

    fn key_for(kind: CipherKind) -> Vec<u8> {
        vec![7u8; kind.key_len()]
    }

    fn round_trip_v1(kind: CipherKind) {
        let key = key_for(kind);
        let client = SsUdp::new(kind, &key, &[], clock()).unwrap();
        let dst = Address::new("203.0.113.5", 53);
        let mut pkt = PacketBuf::with_headroom(client.headroom());
        pkt.extend_from_slice(b"query");
        client.encode(&mut pkt, &dst).unwrap();
        if !kind.is_none() {
            assert_ne!(pkt.as_slice().get(pkt.len() - 5..), Some(&b"query"[..]));
        }
        let from = client.open(&mut pkt).unwrap();
        assert_eq!(from, dst);
        assert_eq!(pkt.as_slice(), b"query");
    }

    #[test]
    fn v1_ciphers_round_trip_in_place() {
        for kind in [
            CipherKind::AES_128_GCM,
            CipherKind::AES_256_GCM,
            CipherKind::CHACHA20_POLY1305,
            CipherKind::AES_256_CTR,
            CipherKind::NONE,
        ] {
            round_trip_v1(kind);
        }
    }

    #[test]
    fn only_an_unsealed_payload_is_framed_beside_itself() {
        let dst = Address::new("203.0.113.9", 53);
        let codec = |kind| SsUdp::new(kind, &key_for(kind), &[], clock()).unwrap();
        let mut head = [0xff; 64];

        let none = codec(CipherKind::NONE);
        let len = none.prefix(&dst, &mut head).unwrap().unwrap();
        let mut whole = PacketBuf::from_slice(b"payload");
        none.encode(&mut whole, &dst).unwrap();
        assert_eq!([&head[..len], b"payload"].concat(), whole.as_slice());

        for kind in [
            CipherKind::AES_128_GCM,
            CipherKind::AES_256_CTR,
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        ] {
            assert!(codec(kind).prefix(&dst, &mut head).is_none(), "{kind}");
        }
    }

    #[test]
    fn a_tampered_packet_is_rejected() {
        let kind = CipherKind::AES_128_GCM;
        let codec = SsUdp::new(kind, &key_for(kind), &[], clock()).unwrap();
        let mut pkt = PacketBuf::with_headroom(codec.headroom());
        pkt.extend_from_slice(b"query");
        codec
            .encode(&mut pkt, &Address::new("1.1.1.1", 53))
            .unwrap();
        let last = pkt.len() - 1;
        pkt.as_mut_slice()[last] ^= 1;
        assert!(codec.open(&mut pkt).is_err());
    }

    fn to_ss_addr(addr: &Address) -> shadowsocks::relay::socks5::Address {
        match addr {
            Address::Socket(addr) => shadowsocks::relay::socks5::Address::SocketAddress(*addr),
            Address::Domain(host, port) => {
                shadowsocks::relay::socks5::Address::DomainNameAddress(host.to_string(), *port)
            }
        }
    }

    fn from_ss_addr(addr: shadowsocks::relay::socks5::Address) -> Address {
        match addr {
            shadowsocks::relay::socks5::Address::SocketAddress(addr) => Address::Socket(addr),
            shadowsocks::relay::socks5::Address::DomainNameAddress(host, port) => {
                Address::new(&host, port)
            }
        }
    }

    #[test]
    fn client_codec_interoperates_with_vendor_wire_format() {
        use bytes::Bytes;
        use shadowsocks::config::{ServerType, ServerUser, ServerUserManager};
        use shadowsocks::context::Context as SsContext;
        use shadowsocks::relay::udprelay::crypto_io::decrypt_client_payload;
        use shadowsocks::relay::udprelay::options::UdpSocketControlData;

        let ctx = SsContext::new_shared(ServerType::Server);
        let dst = Address::new("example.test", 443);
        let from = Address::new("203.0.113.5", 53);

        for kind in [
            CipherKind::NONE,
            CipherKind::AES_128_GCM,
            CipherKind::AES_256_GCM,
            CipherKind::CHACHA20_POLY1305,
            CipherKind::AES_256_CTR,
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        ] {
            let key = key_for(kind);
            let client = SsUdp::new(kind, &key, &[], clock()).unwrap();
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"hello-wire");
            client.encode(&mut pkt, &dst).unwrap();

            let mut wire = pkt.as_slice().to_vec();
            let (len, got_dst, control) =
                decrypt_client_payload(&ctx, kind, &key, &mut wire, None).unwrap();
            assert_eq!(from_ss_addr(got_dst), dst, "{kind:?}");
            assert_eq!(&wire[..len], b"hello-wire", "{kind:?}");

            let mut reply_ctl = UdpSocketControlData::default();
            if let Some(ctl) = control {
                reply_ctl.client_session_id = ctl.client_session_id;
                reply_ctl.server_session_id = 42;
                reply_ctl.packet_id = 1;
            }
            let reply = vendor_test::encrypt_server(
                &ctx,
                kind,
                &key,
                &to_ss_addr(&from),
                &reply_ctl,
                b"reply-wire",
            );
            let mut reply_pkt = PacketBuf::from_slice(&reply);
            let got_from = client.open(&mut reply_pkt).unwrap();
            assert_eq!(got_from, from, "{kind:?}");
            assert_eq!(reply_pkt.as_slice(), b"reply-wire", "{kind:?}");
        }

        // AEAD-2022 AES with EIH multi-user.
        for kind in [
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        ] {
            let ipsk = vec![1u8; kind.key_len()];
            let upsk = vec![2u8; kind.key_len()];
            let mut manager = ServerUserManager::new();
            manager.add_user(ServerUser::new("alice", upsk.clone()));

            let client = SsUdp::new(kind, &upsk, &[Bytes::from(ipsk.clone())], clock()).unwrap();
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"eih-query");
            client.encode(&mut pkt, &dst).unwrap();

            let mut wire = pkt.as_slice().to_vec();
            let (len, got_dst, control) =
                decrypt_client_payload(&ctx, kind, &ipsk, &mut wire, Some(&manager)).unwrap();
            let ctl = control.unwrap();
            assert_eq!(ctl.user.as_deref().map(ServerUser::name), Some("alice"));
            assert_eq!(from_ss_addr(got_dst), dst);
            assert_eq!(&wire[..len], b"eih-query");

            let mut reply_ctl = UdpSocketControlData::default();
            reply_ctl.client_session_id = ctl.client_session_id;
            reply_ctl.server_session_id = 99;
            reply_ctl.packet_id = 1;
            let reply = vendor_test::encrypt_server(
                &ctx,
                kind,
                &upsk,
                &to_ss_addr(&from),
                &reply_ctl,
                b"eih-reply",
            );
            let mut reply_pkt = PacketBuf::from_slice(&reply);
            assert_eq!(client.open(&mut reply_pkt).unwrap(), from);
            assert_eq!(reply_pkt.as_slice(), b"eih-reply");
        }
    }

    #[test]
    fn aead_2022_port_53_is_zero_padded_and_other_ports_unpadded() {
        let key = key_for(AES);
        let client = SsUdp::new(AES, &key, &[], clock()).unwrap();
        let session = session_of(&client);

        for (dst, expect_padded) in [
            (Address::new("1.1.1.1", 53), true),
            (Address::new("1.1.1.1", 443), false),
        ] {
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"dns-payload");
            client.encode(&mut pkt, &dst).unwrap();

            let mut wire = pkt.as_slice().to_vec();
            let (head, body) = wire.split_at_mut(16);
            EcbKey::new(&key).unwrap().decrypt(head).unwrap();
            let ids = PacketIds::read(head).unwrap();
            assert_eq!(ids.session, session.id);
            assert!(body_of(&session.seal).decrypt_packet(&head[4..16], body));
            let plain = &body[..body.len() - AES.tag_len()];
            assert_eq!(plain[0], TYPE_CLIENT);
            let pad_len = usize::from(u16::from_be_bytes([plain[9], plain[10]]));
            if expect_padded {
                assert!((1..=MAX_DNS_PADDING - b"dns-payload".len()).contains(&pad_len));
                assert!(plain[11..11 + pad_len].iter().all(|&b| b == 0));
            } else {
                assert_eq!(pad_len, 0);
            }
        }
    }

    #[test]
    fn aead_2022_rejects_bad_timestamp_type_and_client_session_id() {
        let secs = Arc::new(AtomicU64::new(1_000_000));
        let codec = SsUdp::new(AES, &key_for(AES), &[], at(&secs)).unwrap();

        let seal_custom = |header_type: u8, stamp: u64, client_id: u64, pad_claim: u16| {
            let mut pkt = PacketBuf::with_headroom(codec.headroom());
            pkt.extend_from_slice(b"answer");
            seal_addr(&mut pkt, &Address::new("203.0.113.5", 53)).unwrap();
            pkt.prepend(2).copy_from_slice(&pad_claim.to_be_bytes());
            pkt.prepend(8).copy_from_slice(&client_id.to_be_bytes());
            pkt.prepend(8).copy_from_slice(&stamp.to_be_bytes());
            pkt.prepend(1).fill(header_type);
            let mut ids = [0u8; 16];
            ids[..8].copy_from_slice(&7u64.to_be_bytes());
            ids[8..].copy_from_slice(&1u64.to_be_bytes());
            pkt.advance(AES.tag_len());
            Cipher2022::new(AES, &codec.key, 7)
                .unwrap()
                .encrypt_packet(&ids[4..], pkt.as_mut_slice());
            EcbKey::new(&codec.key).unwrap().encrypt(&mut ids).unwrap();
            pkt.prepend(16).copy_from_slice(&ids);
            pkt
        };

        let cid = session_of(&codec).id;
        assert!(
            codec
                .open(&mut seal_custom(TYPE_CLIENT, 1_000_000, cid, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_031, cid, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000 - 31, cid, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000, cid ^ 1, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000, cid, 500))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000, cid, 0))
                .is_ok()
        );
    }

    #[test]
    fn client_2022_packet_counter_starts_at_zero() {
        let key = key_for(AES);
        let client = SsUdp::new(AES, &key, &[], clock()).unwrap();
        let dst = Address::new("1.1.1.1", 443);
        let ecb = EcbKey::new(&key).unwrap();

        let encode_packet_id = || -> io::Result<u64> {
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"probe");
            client.encode(&mut pkt, &dst)?;
            let mut head = [0u8; 16];
            head.copy_from_slice(&pkt.as_slice()[..16]);
            ecb.decrypt(&mut head).unwrap();
            Ok(PacketIds::read(&head).unwrap().packet)
        };

        assert_eq!(encode_packet_id().unwrap(), 0);
        assert_eq!(encode_packet_id().unwrap(), 1);
    }

    #[test]
    fn existing_aes_session_ignores_bad_tag_higher_packet_id() {
        let secs = Arc::new(AtomicU64::new(1_000_000));
        let codec = SsUdp::new(AES, &key_for(AES), &[], at(&secs)).unwrap();

        let mut establish = PacketBuf::from_slice(&from_server(&codec, 9, 5));
        assert!(codec.open(&mut establish).is_ok());

        for higher in [50u64, 10_000] {
            let mut forged = from_server(&codec, 9, higher);
            *forged.last_mut().unwrap() ^= 1;
            assert!(codec.open(&mut PacketBuf::from_slice(&forged)).is_err());
        }

        for lower in [6u64, 4, 50] {
            let mut valid = PacketBuf::from_slice(&from_server(&codec, 9, lower));
            assert!(codec.open(&mut valid).is_ok(), "packet id {lower}");
            assert_eq!(valid.as_slice(), b"answer");
        }
        let servers = lock(&session_of(&codec).server);
        assert_eq!(servers.current.as_ref().map(|s| s.id), Some(9));
        assert!(servers.previous.is_none());
    }

    fn check_vendor_padding(server: bool) {
        use shadowsocks::config::ServerType;
        use shadowsocks::context::Context as SsContext;
        use shadowsocks::relay::udprelay::options::UdpSocketControlData;

        let ctx = SsContext::new_shared(ServerType::Server);
        let key = key_for(AES);
        let ecb = EcbKey::new(&key).unwrap();
        let addr = to_ss_addr(&Address::new("1.1.1.1", 53));
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 7;
        control.server_session_id = 42;
        control.packet_id = 1;

        for fill in [0, 0xaa] {
            let (mut wire, pad_at) = if server {
                (
                    vendor_test::encrypt_server_with_fill(
                        fill, &ctx, AES, &key, &addr, &control, b"reply",
                    ),
                    17,
                )
            } else {
                (
                    vendor_test::encrypt_client_with_fill(
                        fill,
                        &ctx,
                        AES,
                        &key,
                        &addr,
                        &control,
                        &[],
                        b"query",
                    ),
                    9,
                )
            };
            let (head, body) = wire.split_at_mut(16);
            ecb.decrypt(head).unwrap();
            let ids = PacketIds::read(head).unwrap();
            let dec = Cipher2022::new(AES, &key, ids.session).unwrap();
            assert!(dec.decrypt_packet(&head[4..16], body));
            let plain = &body[..body.len() - AES.tag_len()];
            let pad_len = usize::from(u16::from_be_bytes([plain[pad_at], plain[pad_at + 1]]));
            let padding = &plain[pad_at + 2..pad_at + 2 + pad_len];
            assert!(!padding.is_empty());
            assert!(padding.iter().all(|&byte| byte == 0), "backing {fill:#x}");
        }
    }

    #[test]
    fn vendor_2022_client_zeroes_udp_padding() {
        check_vendor_padding(false);
    }

    #[test]
    fn vendor_2022_server_zeroes_udp_padding() {
        check_vendor_padding(true);
    }
}
