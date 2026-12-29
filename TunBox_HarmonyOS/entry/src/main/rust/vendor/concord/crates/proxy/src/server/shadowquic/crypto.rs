//! Quinn `crypto::ServerConfig` and `crypto::Session` backed by `concord_tls::server::JlsQuicServer`.
//! Delegates QUIC v1 Initial keys/Retry tags to `QuicServerConfig` and implements RFC 9001
//! Handshake/1-RTT `PacketKey` + `HeaderKey` with `aws-lc-rs`.

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use aws_lc_rs::aead;
use bytes::BytesMut;
use concord_tls::server::{
    JlsQuicError, JlsQuicFlight, JlsQuicHandshake, JlsQuicServer, JlsQuicSuite,
};
use quinn::crypto::rustls::QuicServerConfig;
use quinn_proto::crypto::{
    CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig,
    Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::super::ServerError;
use super::forwarder::{AuthHandle, JlsForwarder, LOCAL_CID_LEN, MAX_DCID_LEN};
use super::state::CaptureClaim;

const QUIC_V1: u32 = 0x0000_0001;
const ALERT_DECRYPT_ERROR: u8 = 51;
const ALERT_INTERNAL_ERROR: u8 = 80;
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const TP_ORIG_DCID: u64 = 0x00;
const TP_INITIAL_SCID: u64 = 0x0f;
/// Authenticated peer identity exposed via `quinn::Connection::handshake_data`.
#[derive(Clone, Debug)]
pub(super) struct JlsQuicHandshakeData {
    pub(super) user: Arc<str>,
}

/// Shared TLS/Initial key material for building per-socket [`JlsQuicServerConfig`] instances.
pub(super) struct JlsQuicShared {
    initial: Arc<QuicServerConfig>,
    jls: Arc<JlsQuicServer>,
}

impl JlsQuicShared {
    pub(super) fn new(
        cert_der: Vec<u8>,
        cert_key: Vec<u8>,
        jls: Arc<JlsQuicServer>,
    ) -> Result<Self, ServerError> {
        let invalid = |err: &dyn std::fmt::Display| ServerError::Invalid(err.to_string());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| invalid(&err))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key)),
            )
            .map_err(|err| invalid(&err))?;
        let initial = QuicServerConfig::try_from(Arc::new(tls)).map_err(|err| invalid(&err))?;
        Ok(Self {
            initial: Arc::new(initial),
            jls,
        })
    }

    fn config(&self, fwd: Arc<JlsForwarder>, binding: SessionBinding) -> JlsQuicServerConfig {
        JlsQuicServerConfig {
            initial: self.initial.clone(),
            jls: self.jls.clone(),
            fwd,
            binding,
        }
    }

    pub(super) fn endpoint_config(&self, fwd: Arc<JlsForwarder>) -> JlsQuicServerConfig {
        self.config(fwd, SessionBinding::Template)
    }

    pub(super) fn incoming_config(
        &self,
        fwd: Arc<JlsForwarder>,
        peer: SocketAddr,
        client_scid: ConnectionId,
    ) -> JlsQuicServerConfig {
        self.config(fwd, SessionBinding::Incoming(peer, client_scid))
    }
}

#[derive(Clone, Copy)]
enum SessionBinding {
    Template,
    Incoming(SocketAddr, ConnectionId),
}

/// Per-socket QUIC crypto config authenticating clients with JLS TLS 1.3.
pub(super) struct JlsQuicServerConfig {
    initial: Arc<QuicServerConfig>,
    jls: Arc<JlsQuicServer>,
    fwd: Arc<JlsForwarder>,
    binding: SessionBinding,
}

impl ServerConfig for JlsQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        if version != QUIC_V1 {
            return Err(UnsupportedVersion);
        }
        self.initial.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.initial.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let mut server_tp = Vec::new();
        params.write(&mut server_tp);
        let (orig_dcid, initial_scid) = extract_server_cids(&server_tp);
        let route = match (self.binding, orig_dcid, initial_scid) {
            (SessionBinding::Incoming(peer, scid), Some(dcid), Some(initial_scid)) => {
                match self.fwd.claim_capture(peer, dcid, scid) {
                    Some(claim) => RouteState::Claimed {
                        claim,
                        initial_scid,
                    },
                    None => RouteState::Closed,
                }
            }
            _ => RouteState::Closed,
        };
        Box::new(JlsQuicSession {
            version,
            initial: self.initial.clone(),
            handshake: self.jls.start_handshake(server_tp),
            fwd: self.fwd.clone(),
            route,
            peer_params: None,
            handshake_data: None,
            pending_initial: Vec::new(),
            pending_handshake: Vec::new(),
            pending_1rtt: Vec::new(),
            pending_hs_keys: None,
            pending_app_keys: None,
            next_app_secrets: None,
        })
    }
}

/// Mutually exclusive per-session routing state; every transition happens once through
/// [`JlsQuicSession`]'s helper methods so `Drop` and error arms never duplicate or infer routing.
enum RouteState {
    Claimed {
        claim: CaptureClaim,
        initial_scid: [u8; LOCAL_CID_LEN],
    },
    Authenticated {
        _lease: AuthHandle,
    },
    Closed,
}

struct JlsQuicSession {
    version: u32,
    initial: Arc<QuicServerConfig>,
    handshake: JlsQuicHandshake,
    fwd: Arc<JlsForwarder>,
    route: RouteState,
    peer_params: Option<TransportParameters>,
    handshake_data: Option<JlsQuicHandshakeData>,
    pending_initial: Vec<u8>,
    pending_handshake: Vec<u8>,
    pending_1rtt: Vec<u8>,
    pending_hs_keys: Option<Keys>,
    pending_app_keys: Option<Keys>,
    next_app_secrets: Option<(JlsQuicSuite, Vec<u8>, Vec<u8>)>,
}

impl JlsQuicSession {
    fn take_claim(&mut self) -> Option<CaptureClaim> {
        match self.route {
            RouteState::Claimed { claim, .. } => {
                self.route = RouteState::Closed;
                Some(claim)
            }
            RouteState::Authenticated { .. } | RouteState::Closed => None,
        }
    }

    fn fall_back(&mut self) {
        if let Some(claim) = self.take_claim() {
            self.fwd.fallback_claimed(claim);
        }
    }

    fn fail_unauthenticated(&mut self) -> TransportError {
        self.fall_back();
        crypto_error(ALERT_INTERNAL_ERROR, "JLS client unauthenticated")
    }

    fn fail_rejected(&mut self, alert: u8, reason: &'static str) -> TransportError {
        if let Some(claim) = self.take_claim() {
            self.fwd.discard_claimed(claim);
        }
        crypto_error(alert, reason)
    }

    fn install_flight(
        &mut self,
        claim: CaptureClaim,
        initial_scid: [u8; LOCAL_CID_LEN],
        flight: JlsQuicFlight,
    ) -> Result<bool, TransportError> {
        let Some((peer_params, hs_keys, app_keys)) = (|| {
            let peer_params = TransportParameters::read(
                Side::Server,
                &mut io::Cursor::new(&flight.peer_transport_params),
            )
            .ok()?;
            let hs_keys = build_keys(
                flight.suite,
                &flight.server_handshake_secret,
                &flight.client_handshake_secret,
            )?;
            let app_keys = build_keys(
                flight.suite,
                &flight.server_app_secret,
                &flight.client_app_secret,
            )?;
            Some((peer_params, hs_keys, app_keys))
        })() else {
            return Err(self.fail_unauthenticated());
        };
        let next_client = flight.suite.next_secret(&flight.client_app_secret);
        let next_server = flight.suite.next_secret(&flight.server_app_secret);

        let Some(lease) = self.fwd.authenticate_claimed(claim, initial_scid) else {
            self.route = RouteState::Closed;
            return Err(crypto_error(ALERT_INTERNAL_ERROR, "JLS capture expired"));
        };
        self.route = RouteState::Authenticated { _lease: lease };

        self.peer_params = Some(peer_params);
        self.handshake_data = Some(JlsQuicHandshakeData { user: flight.user });
        self.pending_initial = flight.server_hello;
        self.pending_handshake = flight.handshake_flight;
        self.pending_hs_keys = Some(hs_keys);
        self.pending_app_keys = Some(app_keys);
        self.next_app_secrets = Some((flight.suite, next_client, next_server));
        Ok(true)
    }
}

impl Drop for JlsQuicSession {
    fn drop(&mut self) {
        self.fall_back();
    }
}

impl Session for JlsQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, _side: Side) -> Keys {
        self.initial
            .initial_keys(self.version, dst_cid)
            .unwrap_or_else(|_| unreachable!("QUIC v1 initial keys must succeed"))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.handshake_data
            .clone()
            .map(|data| Box::new(data) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.handshake.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if matches!(self.route, RouteState::Closed) {
            return Err(self.fail_unauthenticated());
        }
        match self.handshake.read_handshake(buf) {
            Ok(Some(flight))
                if let RouteState::Claimed {
                    claim,
                    initial_scid,
                } = self.route =>
            {
                self.install_flight(claim, initial_scid, flight)
            }
            Ok(_) => {
                if let Some(ticket) = self.handshake.take_post_handshake_ticket() {
                    self.pending_1rtt = ticket;
                }
                Ok(false)
            }
            Err(JlsQuicError::Unauthenticated) => Err(self.fail_unauthenticated()),
            Err(JlsQuicError::Rejected { alert, reason }) => Err(self.fail_rejected(alert, reason)),
            Err(JlsQuicError::Protocol(msg)) => {
                if matches!(self.route, RouteState::Authenticated { .. }) {
                    Err(crypto_error(ALERT_DECRYPT_ERROR, &msg))
                } else {
                    Err(self.fail_unauthenticated())
                }
            }
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if !self.pending_initial.is_empty() {
            buf.extend_from_slice(&self.pending_initial);
            self.pending_initial.clear();
            return self.pending_hs_keys.take();
        }
        if !self.pending_handshake.is_empty() {
            buf.extend_from_slice(&self.pending_handshake);
            self.pending_handshake.clear();
            return self.pending_app_keys.take();
        }
        if !self.pending_1rtt.is_empty() {
            buf.extend_from_slice(&self.pending_1rtt);
            self.pending_1rtt.clear();
        }
        None
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (suite, client, server) = self.next_app_secrets.as_mut()?;
        let local = build_packet_key(*suite, server)?;
        let remote = build_packet_key(*suite, client)?;
        *client = suite.next_secret(client);
        *server = suite.next_secret(server);
        Some(KeyPair { local, remote })
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

struct JlsPacketKey {
    key: aead::LessSafeKey,
    iv: [u8; IV_LEN],
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl JlsPacketKey {
    fn nonce(&self, packet: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        let pn = packet.to_be_bytes();
        for (dst, src) in nonce[IV_LEN - 8..].iter_mut().zip(pn) {
            *dst ^= src;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for JlsPacketKey {
    #[allow(
        clippy::expect_used,
        reason = "AEAD seal failure is unrecoverable; never transmit plaintext"
    )]
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_out) = payload_tag.split_at_mut(payload_tag.len() - TAG_LEN);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(&*header), payload)
            .expect("QUIC AEAD seal must not fail");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .key
            .open_in_place(
                self.nonce(packet),
                aead::Aad::from(header),
                payload.as_mut(),
            )
            .map_err(|_| CryptoError)?;
        let len = plain.len();
        payload.truncate(len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

struct JlsHeaderKey(aead::quic::HeaderProtectionKey);

impl JlsHeaderKey {
    fn xor_header(&self, pn_offset: usize, packet: &mut [u8], unmask: bool) {
        let sample_end = pn_offset + 4 + self.0.algorithm().sample_len();
        if packet.len() < sample_end || pn_offset == 0 {
            return;
        }
        let (header, rest_after_pn) = packet.split_at_mut(pn_offset + 4);
        let Some(sample) = rest_after_pn.get(..self.0.algorithm().sample_len()) else {
            return;
        };
        let Ok(mask) = self.0.new_mask(sample) else {
            return;
        };
        let Some((first, rest)) = header.split_first_mut() else {
            return;
        };
        let bits = if *first & 0x80 != 0 { 0x0f } else { 0x1f };
        let first_plain = if unmask {
            *first ^ (mask[0] & bits)
        } else {
            *first
        };
        let pn_len = usize::from(first_plain & 0x03) + 1;
        *first ^= mask[0] & bits;
        let pn_start = pn_offset - 1;
        let pn_end = (pn_start + pn_len).min(rest.len());
        if let Some(pn_bytes) = rest.get_mut(pn_start..pn_end) {
            for (dst, &m) in pn_bytes.iter_mut().zip(&mask[1..]) {
                *dst ^= m;
            }
        }
    }
}

impl HeaderKey for JlsHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor_header(pn_offset, packet, true);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor_header(pn_offset, packet, false);
    }

    fn sample_size(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

fn hp_algorithm(suite: JlsQuicSuite) -> &'static aead::quic::Algorithm {
    match suite {
        JlsQuicSuite::Aes128Gcm => &aead::quic::AES_128,
        JlsQuicSuite::Aes256Gcm => &aead::quic::AES_256,
        JlsQuicSuite::ChaCha20Poly1305 => &aead::quic::CHACHA20,
    }
}

fn build_packet_key(suite: JlsQuicSuite, secret: &[u8]) -> Option<Box<dyn PacketKey>> {
    let key_bytes = suite.expand_quic_label(secret, "quic key", suite.key_len());
    let iv_bytes = suite.expand_quic_label(secret, "quic iv", IV_LEN);
    let iv: [u8; IV_LEN] = iv_bytes.try_into().ok()?;
    let unbound = aead::UnboundKey::new(suite.aead_algorithm(), &key_bytes).ok()?;
    let (confidentiality_limit, integrity_limit) = match suite {
        // RFC 9001 §6.6 AEAD usage limits for AES-GCM and ChaCha20-Poly1305.
        JlsQuicSuite::Aes128Gcm | JlsQuicSuite::Aes256Gcm => (1 << 23, 1 << 52),
        JlsQuicSuite::ChaCha20Poly1305 => (u64::MAX, 1 << 36),
    };
    Some(Box::new(JlsPacketKey {
        key: aead::LessSafeKey::new(unbound),
        iv,
        confidentiality_limit,
        integrity_limit,
    }))
}

fn build_header_key(suite: JlsQuicSuite, secret: &[u8]) -> Option<Box<dyn HeaderKey>> {
    let hp_bytes = suite.expand_quic_label(secret, "quic hp", suite.key_len());
    let key = aead::quic::HeaderProtectionKey::new(hp_algorithm(suite), &hp_bytes).ok()?;
    Some(Box::new(JlsHeaderKey(key)))
}

fn build_keys(suite: JlsQuicSuite, local_secret: &[u8], remote_secret: &[u8]) -> Option<Keys> {
    Some(Keys {
        header: KeyPair {
            local: build_header_key(suite, local_secret)?,
            remote: build_header_key(suite, remote_secret)?,
        },
        packet: KeyPair {
            local: build_packet_key(suite, local_secret)?,
            remote: build_packet_key(suite, remote_secret)?,
        },
    })
}

/// Extracts `original_destination_connection_id` (0x00) and `initial_source_connection_id`
/// (0x0f) from serialized QUIC transport parameters.
fn extract_server_cids(mut tp: &[u8]) -> (Option<ConnectionId>, Option<[u8; LOCAL_CID_LEN]>) {
    let mut orig_dcid = None;
    let mut initial_scid = None;
    while let Some(id) = read_quic_varint(&mut tp) {
        let Some(len) = read_quic_varint(&mut tp).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some((val, rest)) = tp.split_at_checked(len) else {
            break;
        };
        if id == TP_ORIG_DCID && val.len() <= MAX_DCID_LEN {
            orig_dcid = Some(ConnectionId::new(val));
        } else if id == TP_INITIAL_SCID {
            initial_scid = val.try_into().ok();
        }
        tp = rest;
    }
    (orig_dcid, initial_scid)
}

fn read_quic_varint(buf: &mut &[u8]) -> Option<u64> {
    let &first = buf.first()?;
    let len = 1usize << (first >> 6);
    let (head, rest) = buf.split_at_checked(len)?;
    *buf = rest;
    let mut val = u64::from(first & 0x3f);
    if let Some(tail) = head.get(1..) {
        for &b in tail {
            val = (val << 8) | u64::from(b);
        }
    }
    Some(val)
}

fn crypto_error(alert: u8, reason: &str) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(alert),
        frame: None,
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::rand::SystemRandom;
    use concord_tls::JlsAuth;

    use super::super::tests::{
        alloc, build_jls_quic_ch, client_tp, make_jls_quic_shared, make_test_forwarder,
        seal_client_hello, server_tp,
    };
    use super::*;

    #[tokio::test]
    async fn closed_session_read_handshake_short_circuits_before_tls_and_replay() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let (_jls, shared) = make_jls_quic_shared(&auth);
        let (fwd, stop) = make_test_forwarder();
        // Warm up the mutex (lazy-allocated on Darwin) before counting allocations.
        let _ = fwd.claim_capture(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            ConnectionId::new(&[]),
            ConnectionId::new(&[]),
        );
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();
        let tp = client_tp(&[1, 2, 3, 4]);
        let mut ch = build_jls_quic_ch(pub_bytes.as_ref(), &[0x0304], Some(b"h3"), &tp, false);
        seal_client_hello(&auth, &mut ch);

        let peer = std::net::SocketAddr::from(([10, 140, 0, 1], 44_300));
        let mut sess =
            Arc::new(shared.incoming_config(fwd, peer, ConnectionId::new(&[1, 2, 3, 4])))
                .start_session(
                    QUIC_V1,
                    &server_tp(&[0xdd; 8], Some(&[0xaa; LOCAL_CID_LEN])),
                );
        let (res, allocs) = alloc::measure(|| sess.read_handshake(&ch));
        let err = res.expect_err("closed session");
        assert_eq!(err.code, TransportErrorCode::crypto(80));
        // Only `crypto_error`'s static reason string allocates; TLS, replay filter, TP, and HKDF never run.
        assert_eq!(
            allocs, 1,
            "closed session must fail before TLS/replay/TP/HKDF work (got {allocs} allocs)"
        );
        stop.cancel();
    }
}
