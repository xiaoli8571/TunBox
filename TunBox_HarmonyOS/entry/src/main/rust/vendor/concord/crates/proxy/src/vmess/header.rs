//! Shared VMess AEAD/legacy handshake framing, AuthID block cipher, and response header codec.

use std::io;
use std::sync::Arc;

#[cfg(feature = "server")]
use aes::cipher::BlockCipherDecrypt;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use concord_common::Address;
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngExt;

use super::cfb::CfbEncryptor;
use super::crypto::{
    OPT_AUTH_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING, OVERHEAD, Security,
    VERSION, alter_key, command_key, fnv1a, head16, kdf, md5_parts, sha256_parts,
};
use super::one_shot::{one_shot_open, one_shot_seal};
use crate::addr_codec::VMESS;
use crate::ctx::Clock;
use crate::util::invalid_data;
use crate::v2ray::user_id;

const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

const AUTH_ID_SALT: &str = "AES Auth ID Encryption";
const AUTH_ID_BODY_LEN: usize = 12;
const AEAD_KEY_LEN: usize = 16;
const AEAD_NONCE_LEN: usize = 12;

pub(crate) const SEALED_LENGTH: usize = 2 + OVERHEAD;

#[derive(Clone, Copy)]
struct AeadStage {
    key_salt: &'static str,
    nonce_salt: &'static str,
}

const REQ_LENGTH_STAGE: AeadStage = AeadStage {
    key_salt: "VMess Header AEAD Key_Length",
    nonce_salt: "VMess Header AEAD Nonce_Length",
};
const REQ_HEADER_STAGE: AeadStage = AeadStage {
    key_salt: "VMess Header AEAD Key",
    nonce_salt: "VMess Header AEAD Nonce",
};
const RESP_LENGTH_STAGE: AeadStage = AeadStage {
    key_salt: "AEAD Resp Header Len Key",
    nonce_salt: "AEAD Resp Header Len IV",
};
const RESP_HEADER_STAGE: AeadStage = AeadStage {
    key_salt: "AEAD Resp Header Key",
    nonce_salt: "AEAD Resp Header IV",
};

/// Shared AEAD key-derivation material, path, and AAD for a VMess request or response header.
pub(crate) struct HeaderAead<'a, const N: usize> {
    key_material: &'a [u8; 16],
    nonce_material: &'a [u8; 16],
    path: [&'a [u8]; N],
    aad: &'a [u8],
}

impl<'a> HeaderAead<'a, 2> {
    pub(crate) fn request(
        cmd_key: &'a [u8; 16],
        auth_id: &'a [u8; 16],
        conn_nonce: &'a [u8; 8],
    ) -> Self {
        Self {
            key_material: cmd_key,
            nonce_material: cmd_key,
            path: [auth_id, conn_nonce],
            aad: auth_id,
        }
    }
}

impl<'a> HeaderAead<'a, 0> {
    pub(crate) fn response(key: &'a [u8; 16], iv: &'a [u8; 16]) -> Self {
        Self {
            key_material: key,
            nonce_material: iv,
            path: [],
            aad: &[],
        }
    }
}

impl<'a, const N: usize> HeaderAead<'a, N> {
    fn derive(&self, stage: AeadStage) -> ([u8; AEAD_KEY_LEN], [u8; AEAD_NONCE_LEN]) {
        let key_full = kdf(self.key_material, stage.key_salt, &self.path);
        let nonce_full = kdf(self.nonce_material, stage.nonce_salt, &self.path);
        let mut key = [0u8; AEAD_KEY_LEN];
        key.iter_mut()
            .zip(key_full)
            .for_each(|(slot, byte)| *slot = byte);
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce
            .iter_mut()
            .zip(nonce_full)
            .for_each(|(slot, byte)| *slot = byte);
        (key, nonce)
    }

    fn seal(&self, stage: AeadStage, plain: &[u8]) -> io::Result<Vec<u8>> {
        let (key, nonce) = self.derive(stage);
        one_shot_seal(&key, &nonce, self.aad, plain)
    }

    fn open(&self, stage: AeadStage, sealed: &mut [u8]) -> io::Result<usize> {
        let (key, nonce) = self.derive(stage);
        one_shot_open(&key, &nonce, self.aad, sealed)
    }
}

fn auth_id_crc(body: &[u8; AUTH_ID_BODY_LEN]) -> [u8; 4] {
    crc32fast::hash(body).to_be_bytes()
}

/// AES-128 ECB block cipher with CRC32 integrity check for VMess AEAD AuthIDs.
pub(crate) struct AuthIdCipher {
    cipher: aes::Aes128,
}

impl AuthIdCipher {
    pub(crate) fn new(cmd_key: &[u8; 16]) -> Self {
        let auth_key = head16(&kdf(cmd_key, AUTH_ID_SALT, &[]));
        Self {
            cipher: aes::Aes128::new(&auth_key.into()),
        }
    }

    pub(crate) fn seal(&self, now: i64, random: [u8; 4]) -> [u8; 16] {
        let mut body = [0u8; AUTH_ID_BODY_LEN];
        let (stamp, rand_slot) = body.split_at_mut(8);
        stamp.copy_from_slice(&now.to_be_bytes());
        rand_slot.copy_from_slice(&random);
        let crc = auth_id_crc(&body);
        let mut auth = [0u8; 16];
        let (out_body, out_crc) = auth.split_at_mut(AUTH_ID_BODY_LEN);
        out_body.copy_from_slice(&body);
        out_crc.copy_from_slice(&crc);
        let mut block = aes::Block::from(auth);
        self.cipher.encrypt_block(&mut block);
        block.into()
    }

    #[cfg(feature = "server")]
    pub(crate) fn open(&self, auth_id: &[u8; 16]) -> Option<([u8; 16], u64)> {
        let mut block = aes::Block::from(*auth_id);
        self.cipher.decrypt_block(&mut block);
        let plain: [u8; 16] = block.into();
        let (raw_body, check) = plain.split_at(AUTH_ID_BODY_LEN);
        let mut body = [0u8; AUTH_ID_BODY_LEN];
        body.copy_from_slice(raw_body);
        if check != auth_id_crc(&body) {
            return None;
        }
        let mut stamp_bytes = [0u8; 8];
        stamp_bytes.copy_from_slice(body.split_at(8).0);
        Some((plain, u64::from_be_bytes(stamp_bytes)))
    }
}

/// Valid VMess command + destination combinations: TCP and UDP carry an address, while
/// MUX carries no address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RequestTarget {
    Tcp(Address),
    Udp(Address),
    Mux,
}

impl RequestTarget {
    const fn wire_byte(&self) -> u8 {
        match self {
            Self::Tcp(_) => CMD_TCP,
            Self::Udp(_) => CMD_UDP,
            Self::Mux => CMD_MUX,
        }
    }

    const fn is_udp(&self) -> bool {
        matches!(self, Self::Udp(_))
    }
}

/// Independent VMess AEAD body framing options negotiated in the request header.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct RequestOptions {
    pub(crate) global_padding: bool,
    pub(crate) authenticated_length: bool,
}

pub(super) enum HandshakeAuth {
    Aead,
    Legacy([u8; 16]),
}

pub(crate) struct VmessCfg {
    pub(crate) user: [u8; 16],
    pub(super) auth: HandshakeAuth,
    pub(crate) security: Security,
    pub(crate) options: RequestOptions,
    pub(crate) clock: Clock,
}

impl VmessCfg {
    pub(crate) fn new(
        uuid: &str,
        alter_id: u32,
        security: Security,
        options: RequestOptions,
        clock: Clock,
    ) -> Self {
        let id = user_id(uuid);
        let auth = if alter_id > 0 {
            HandshakeAuth::Legacy(alter_key(&id))
        } else {
            HandshakeAuth::Aead
        };
        VmessCfg {
            user: command_key(&id),
            auth,
            security,
            options,
            clock,
        }
    }

    fn seconds(&self) -> u64 {
        (self.clock)()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }

    pub(super) fn prepare_with_rng(
        &self,
        target: RequestTarget,
        rng: &mut impl rand::Rng,
    ) -> OutboundRequest {
        OutboundRequest::new_with_rng(self.security, target, self.options, rng)
    }

    pub(super) fn handshake_with_rng(
        &self,
        outbound: &OutboundRequest,
        rng: &mut impl rand::Rng,
    ) -> io::Result<Vec<u8>> {
        let now = self.seconds();
        match &self.auth {
            HandshakeAuth::Legacy(alter) => {
                outbound.seal_legacy_with_rng(&self.user, alter, now, rng)
            }
            HandshakeAuth::Aead => {
                outbound.seal_aead_with_rng(&self.user, i64::try_from(now).unwrap_or(0), rng)
            }
        }
    }

    pub(super) fn handshake(&self, outbound: &OutboundRequest) -> io::Result<Vec<u8>> {
        self.handshake_with_rng(outbound, &mut rand::rng())
    }
}

/// Outbound VMess request paired inseparably with the target used to derive its header options,
/// preventing mismatched `(Request, RequestTarget)` pairs from ever being encoded.
pub(crate) struct OutboundRequest {
    request: Arc<Request>,
    target: RequestTarget,
}

impl OutboundRequest {
    pub(crate) fn new_with_rng(
        security: Security,
        target: RequestTarget,
        options: RequestOptions,
        rng: &mut impl rand::Rng,
    ) -> Self {
        let request = Request::new_with_rng(security, &target, options, rng);
        Self {
            request: Arc::new(request),
            target,
        }
    }

    pub(crate) fn request(&self) -> &Arc<Request> {
        &self.request
    }

    pub(crate) fn encode_with_rng(&self, rng: &mut impl rand::Rng) -> io::Result<Vec<u8>> {
        let padding: u8 = rng.random_range(0..16);
        let padding_len = usize::from(padding);
        let mut out = Vec::with_capacity(64 + padding_len);
        out.push(VERSION);
        out.extend_from_slice(&self.request.nonce);
        out.extend_from_slice(&self.request.key);
        out.push(self.request.response_header);
        out.push(self.request.option);
        out.push((padding << 4) | self.request.security.wire_byte());
        out.push(0);
        out.push(self.target.wire_byte());
        match &self.target {
            RequestTarget::Tcp(dst) | RequestTarget::Udp(dst) => VMESS.write(dst, &mut out)?,
            RequestTarget::Mux => {}
        }
        let at = out.len();
        out.resize(at + padding_len, 0);
        let (_, pad) = out.split_at_mut(at);
        rng.fill(pad);
        let hash = fnv1a(&out);
        out.extend_from_slice(&hash.to_be_bytes());
        Ok(out)
    }

    /// The AEAD handshake: auth id, sealed length, nonce, sealed header.
    pub(crate) fn seal_aead_with_rng(
        &self,
        user: &[u8; 16],
        now: i64,
        rng: &mut impl rand::Rng,
    ) -> io::Result<Vec<u8>> {
        let header = self.encode_with_rng(rng)?;
        let mut random = [0u8; 4];
        rng.fill(&mut random);
        let auth_id = AuthIdCipher::new(user).seal(now, random);

        let mut connection_nonce = [0u8; 8];
        rng.fill(&mut connection_nonce);
        seal_request_header(user, &auth_id, &connection_nonce, &header)
    }

    /// The legacy handshake used when `alterId > 0`.
    pub(crate) fn seal_legacy_with_rng(
        &self,
        user: &[u8; 16],
        alter: &[u8; 16],
        now: u64,
        rng: &mut impl rand::Rng,
    ) -> io::Result<Vec<u8>> {
        let mut header = self.encode_with_rng(rng)?;
        let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(alter)
            .map_err(|_| invalid_data("bad alter key"))?;
        mac.update(&now.to_be_bytes());
        let id_hash = mac.finalize().into_bytes();
        let stamp = now.to_be_bytes();
        let iv = md5_parts(&[&stamp, &stamp, &stamp, &stamp]);
        let mut out = Vec::with_capacity(16 + header.len());
        out.extend_from_slice(&id_hash);
        CfbEncryptor::new(user, &iv)?.seal(&mut out, |plain| {
            plain.append(&mut header);
            Ok(())
        })?;
        Ok(out)
    }
}

/// The AEAD handshake of `header`, whatever it holds: auth id, sealed length, nonce, sealed
/// header.
pub(crate) fn seal_request_header(
    user: &[u8; 16],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
    header: &[u8],
) -> io::Result<Vec<u8>> {
    let length = u16::try_from(header.len()).map_err(|_| invalid_data("header too long"))?;
    let aead = HeaderAead::request(user, auth_id, connection_nonce);

    let mut out = Vec::with_capacity(16 + SEALED_LENGTH + 8 + header.len() + OVERHEAD);
    out.extend_from_slice(auth_id);
    out.extend_from_slice(&aead.seal(REQ_LENGTH_STAGE, &length.to_be_bytes())?);
    out.extend_from_slice(connection_nonce);
    out.extend_from_slice(&aead.seal(REQ_HEADER_STAGE, header)?);
    Ok(out)
}

pub(crate) struct Request {
    pub(crate) key: [u8; 16],
    pub(crate) nonce: [u8; 16],
    pub(crate) response_header: u8,
    pub(crate) security: Security,
    pub(crate) option: u8,
}

impl Request {
    #[cfg(test)]
    pub(crate) fn new(security: Security, target: &RequestTarget, options: RequestOptions) -> Self {
        Self::new_with_rng(security, target, options, &mut rand::rng())
    }

    fn new_with_rng(
        security: Security,
        target: &RequestTarget,
        options: RequestOptions,
        rng: &mut impl rand::Rng,
    ) -> Self {
        let mut option = 0;
        match security {
            Security::None => {
                if target.is_udp() {
                    option = OPT_CHUNK_STREAM;
                }
            }
            Security::Legacy => option = OPT_CHUNK_STREAM,
            Security::Aes128Gcm | Security::Chacha20Poly1305 => {
                option = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
                if options.global_padding {
                    option |= OPT_GLOBAL_PADDING;
                }
                if options.authenticated_length {
                    option |= OPT_AUTH_LENGTH;
                }
            }
        }
        Request {
            key: rng.random(),
            nonce: rng.random(),
            response_header: rng.random(),
            security,
            option,
        }
    }

    /// The opened request header: version, body nonce and key, response byte, option,
    /// padding and security, a reserved byte, the command, then the address, padding and a
    /// checksum, which sing-vmess skips unchecked.
    #[cfg(feature = "server")]
    pub(crate) fn decode_header(header: &[u8]) -> Option<(Request, RequestTarget)> {
        let (prefix, tail) = header.split_first_chunk::<38>()?;
        if tail.is_empty() {
            return None;
        }
        let &[version, ref rest @ ..] = prefix;
        if version != VERSION {
            return None;
        }
        let (raw_nonce, rest) = rest.split_at(16);
        let (raw_key, raw_flags) = rest.split_at(16);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(raw_nonce);
        let mut key = [0u8; 16];
        key.copy_from_slice(raw_key);
        let mut flags = [0u8; 5];
        flags.copy_from_slice(raw_flags);
        let [response_header, option, mixed, _, command] = flags;
        let security = Security::from_wire_byte(mixed & 0x0f)?;
        let target = if command == CMD_MUX {
            RequestTarget::Mux
        } else {
            let wrap: fn(Address) -> RequestTarget = match command {
                CMD_TCP => RequestTarget::Tcp,
                CMD_UDP if option != 0 => RequestTarget::Udp,
                _ => return None,
            };
            let (dst, _) = VMESS.parse(tail).ok()??;
            wrap(dst)
        };
        let request = Request {
            key,
            nonce,
            response_header,
            security,
            option,
        };
        Some((request, target))
    }

    pub(crate) fn response_aead_keys(&self) -> ([u8; 16], [u8; 16]) {
        let key = sha256_parts(&[&self.key]);
        let nonce = sha256_parts(&[&self.nonce]);
        (head16(&key), head16(&nonce))
    }

    pub(crate) fn response_legacy_keys(&self) -> ([u8; 16], [u8; 16]) {
        (md5_parts(&[&self.key]), md5_parts(&[&self.nonce]))
    }
}

#[cfg(feature = "server")]
impl HeaderAead<'_, 2> {
    pub(crate) fn open_length(&self, sealed: &mut [u8; SEALED_LENGTH]) -> Option<u16> {
        let opened = self.open(REQ_LENGTH_STAGE, sealed).ok()?;
        Some(u16::from_be_bytes(sealed.get(..opened)?.try_into().ok()?))
    }

    pub(crate) fn open_header(&self, sealed: &mut [u8]) -> Option<(Request, RequestTarget)> {
        let opened = self.open(REQ_HEADER_STAGE, sealed).ok()?;
        Request::decode_header(sealed.get(..opened)?)
    }
}

impl HeaderAead<'_, 0> {
    pub(crate) fn open_length(&self, sealed: &mut [u8]) -> io::Result<usize> {
        let plain = self.open(RESP_LENGTH_STAGE, sealed)?;
        let bytes = sealed
            .get(..plain)
            .and_then(|p| <[u8; 2]>::try_from(p).ok());
        bytes
            .map(|b| usize::from(u16::from_be_bytes(b)))
            .ok_or_else(|| invalid_data("bad response length"))
    }

    pub(crate) fn open_header(&self, sealed: &mut [u8]) -> io::Result<()> {
        self.open(RESP_HEADER_STAGE, sealed).map(|_| ())
    }
}

/// The server's sealed response header: the request's response byte and option, no command.
/// The option is echoed as sing-vmess, mihomo's server, writes it (`service.go:388`, `:414`);
/// v2ray and xray write a zero option (`encoding/server.go:391`, `:327`, from
/// `inbound/inbound.go:301-303`, `:306-308`), and no client acts on the byte.
#[cfg(feature = "server")]
pub(crate) fn seal_response_header(
    request: &Request,
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Option<Vec<u8>> {
    let aead = HeaderAead::response(key, iv);
    let mut out = aead.seal(RESP_LENGTH_STAGE, &4u16.to_be_bytes()).ok()?;
    out.extend(
        aead.seal(
            RESP_HEADER_STAGE,
            &[request.response_header, request.option, 0, 0],
        )
        .ok()?,
    );
    Some(out)
}

#[cfg(all(test, feature = "server"))]
pub(crate) mod test_rng {
    use core::convert::Infallible;

    pub(crate) struct SeqRng(pub(crate) u8);

    impl SeqRng {
        fn next_byte(&mut self) -> u8 {
            let out = self.0;
            self.0 = self.0.wrapping_add(1);
            out
        }
    }

    impl rand::TryRng for SeqRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut buf = [0u8; 4];
            for slot in &mut buf {
                *slot = self.next_byte();
            }
            Ok(u32::from_le_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut buf = [0u8; 8];
            for slot in &mut buf {
                *slot = self.next_byte();
            }
            Ok(u64::from_le_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            for slot in dst {
                *slot = self.next_byte();
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use aws_lc_rs::digest::{SHA256, digest};
    use md5::Digest as _;

    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn independent_fnv1a(data: &[u8]) -> u32 {
        let mut hash = 0x811c_9dc5u32;
        for &byte in data {
            hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        }
        hash
    }

    fn open_aes_128_gcm(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).unwrap());
        let nonce = Nonce::try_assume_unique_for_key(nonce).unwrap();
        let mut buf = ciphertext.to_vec();
        let plain = key.open_in_place(nonce, Aad::from(aad), &mut buf).unwrap();
        plain.to_vec()
    }

    #[derive(Debug)]
    enum RngStep {
        U32(u32),
        Bytes(Vec<u8>),
    }

    /// Single ordered deterministic RNG script enforcing both call kind (`u32` vs `fill_bytes`)
    /// and exact requested byte length across Concord's full handshake sequence:
    /// 1. key[16]: 16 × `U32`
    /// 2. nonce[16]: 16 × `U32`
    /// 3. response_header: 1 × `U32`
    /// 4. padding_len: 1 × `U32` (`(pad_len as u32) << 28`)
    /// 5. header padding: 1 × `Bytes(pad_len)` (including empty slice when `pad_len == 0`)
    /// 6. (AEAD only) AuthID random: 1 × `Bytes(4)`
    /// 7. (AEAD only) connection nonce: 1 × `Bytes(8)`
    struct ScriptedRng {
        steps: VecDeque<RngStep>,
    }

    impl ScriptedRng {
        fn for_case(tag: u8, pad_len: usize, pad_fill: &[u8], aead: bool) -> Self {
            assert_eq!(pad_fill.len(), pad_len);
            let mut steps = VecDeque::with_capacity(37);
            for i in 0..16u8 {
                steps.push_back(RngStep::U32(u32::from(tag.wrapping_add(i))));
            }
            for i in 0..16u8 {
                steps.push_back(RngStep::U32(u32::from(
                    tag.wrapping_add(0x20).wrapping_add(i),
                )));
            }
            steps.push_back(RngStep::U32(u32::from(tag.wrapping_add(0x40))));
            steps.push_back(RngStep::U32(u32::try_from(pad_len).unwrap() << 28));
            steps.push_back(RngStep::Bytes(pad_fill.to_vec()));
            if aead {
                steps.push_back(RngStep::Bytes(
                    (0..4u8)
                        .map(|i| tag.wrapping_add(0x50).wrapping_add(i))
                        .collect(),
                ));
                steps.push_back(RngStep::Bytes(
                    (0..8u8)
                        .map(|i| tag.wrapping_add(0x60).wrapping_add(i))
                        .collect(),
                ));
            }
            Self { steps }
        }

        fn is_exhausted(&self) -> bool {
            self.steps.is_empty()
        }
    }

    impl rand::TryRng for ScriptedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            match self.steps.pop_front() {
                Some(RngStep::U32(v)) => Ok(v),
                other => panic!("unexpected u32 RNG draw; expected {other:?}"),
            }
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            panic!("unexpected u64 RNG draw");
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            match self.steps.pop_front() {
                Some(RngStep::Bytes(expected)) => {
                    assert_eq!(
                        dst.len(),
                        expected.len(),
                        "fill_bytes length mismatch: got {}, expected {}",
                        dst.len(),
                        expected.len()
                    );
                    dst.copy_from_slice(&expected);
                    Ok(())
                }
                other => panic!(
                    "unexpected fill_bytes({}) RNG draw; expected {other:?}",
                    dst.len()
                ),
            }
        }
    }

    #[test]
    fn outbound_aead_and_legacy_known_answer_vectors_match_sing_vmess() {
        // Known-answer vectors captured directly from upstream github.com/metacubex/sing-vmess v0.2.5
        // Client.{DialConn, DialPacketConn, DialXUDPPacketConn} writeHandshake output with fixed
        // ClientWithTimeFunc(1_700_000_000), scripted crypto/rand.Reader, and deterministic PaddingIntn
        // (isolated subprocess per case so sing/common/buf's sync.Pool yields zeroed padding bytes).
        // uuid = b831381d-6324-4d53-ad4f-8cda48b30811, now = 1_700_000_000, dst = example.com:443.
        // Reproducer: `GOPROXY=off go build -o ./gen . && ./gen` in archived `vmess-vectors/`.
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let now_secs: u64 = 1_700_000_000;
        let clock = Arc::new(move || UNIX_EPOCH + Duration::from_secs(now_secs));
        let dst = Address::new("example.com", 443);

        let auto_hex = if cfg!(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "s390x"
        )) {
            "4eee531217823c1de080b0c63f54a9249f5bbc173916681c72aae94bcc54b02525476162636465666768079e794559e4f983b6e806771c2a529817008a6bc5a8cebeae71b24a16f61de89c34ed67c0571d229fa7ab54976a65e90a06bca9ca926bcb330a4bbab7915dc2f194608d9194ec17608eceb33ff616a867"
        } else {
            "4eee531217823c1de080b0c63f54a9249f5bbc173916681c72aae94bcc54b02525476162636465666768079e794559e4f983b6e806771c2a529817008a6bc5a8cebeae71b24a16f61de89c34ed60c0571d229fa7ab54976a65e90a06bca9ca926bcb330a4bbab724acec3e7e003d0bd6809ac515fe43fdbf86d1bf"
        };

        // (cipher, wire_cmd, global_padding, auth_len, alter_id, pad_len, tag, upstream_hex)
        type VectorRow = (&'static str, u8, bool, bool, u32, usize, u8, &'static str);
        let vectors: [VectorRow; 16] = [
            ("auto", 1, false, false, 0, 8, 0x01, auto_hex),
            (
                "aes-128-gcm",
                1,
                false,
                false,
                0,
                0,
                0x11,
                "9c990bbd1c6bf64a6ef305c64d60ef77847df06d0eef055f533b47704315e6a7845171727374757677786dcc4e2e4644fd52d0232eee5bf88183fb869a06d253b278625d5916bf193311aa52c376a1c5c4d1f18fb91f2774b8aa34bbe05c52e31e5c4925a67d7a0877d0bcf5d4df2aededae90",
            ),
            (
                "aes-128-gcm",
                1,
                true,
                false,
                0,
                8,
                0x21,
                "7f9ddd066b7d9a52e1e75b6123d2c845585c5cb7beea6430bf19168ad843aca521c78182838485868788708035ad46d50d01cd7a54ce5637fc0dce07a80c61d73dcac37a25da2662122230cf7f79d4675249c5589d54db7ed9d8ed7a8e9f8f1f5e5c3605a2b09f1df578f32eb58a201a6242e6489e0c168ad3da9b",
            ),
            (
                "aes-128-gcm",
                1,
                false,
                true,
                0,
                0,
                0x31,
                "e271b43a7fc8fcca9035c222b1e74cea9caa1cee80c04c69adc71ee04dc91a4f2ab09192939495969798300857f882340095c1586e7265037fa84a5338d41393474db31636447895744930503bfa3307e9575161d0b865bd257540f61dd03f2a9934ae6880fd7e5820bc19945b58b76a5cf727",
            ),
            (
                "aes-128-gcm",
                1,
                true,
                true,
                0,
                8,
                0x41,
                "d356f23d6da8a5959f6112dc5d34d48d2127602482a868d92688e6c6f3b1cb617c37a1a2a3a4a5a6a7a8fcbcd0dcba870cbe7185cdc52b1ac095a2ebd3de1c75959f1cbc8e5898a48bd35428422bbd0c5a36e5d76bd673206443d23a472a880b940c542364690ed240d60df7cc4f0d9235e6a061be1089eede19fb",
            ),
            (
                "chacha20-poly1305",
                2,
                true,
                true,
                0,
                8,
                0x51,
                "c0fffc5acffbf8cc0940d476ba8d6c1892eb82b4600023eb6537e609706c01ad5e23b1b2b3b4b5b6b7b8db24dcce7e8ef982700528d9f74c45e51500c4ef308e7b1d6752b694edac68232ff053b8fc1200e17bfbbb78a8d0540b4f3ba7ce07483e189e88251b04406e7e3ab09b2f789a1cfe8adc535098d7018bb9",
            ),
            (
                "chacha20-poly1305",
                3,
                false,
                false,
                0,
                0,
                0x61,
                "44b752ff8b4bf5f67ef87886a1c7376707c76a3c81eb789e4fd9d301dabe069dd38cc1c2c3c4c5c6c7c893226b5e5558de225b80df085d1f2a95ace9bbf0073511136de4c66d563d09cac7554d724b30f1f8e7ad1baff7ed8728b7eeb0c177604a1abbd2",
            ),
            (
                "none",
                1,
                false,
                false,
                0,
                0,
                0x71,
                "6e62243f0d72694a979928b895f59af0216d69aeed09c80d0d24eda4180ed02e5515d1d2d3d4d5d6d7d8d7acd08fc105c46e2fbc67973634e4c2e28dea3d3fffa8987e0fcfe939a32d96b652057ef85b793b2bfe92ae384107fdf992b737127a8604bff3291277fc1145ce3bb41b9766ca39a4",
            ),
            (
                "none",
                1,
                true,
                true,
                0,
                8,
                0x81,
                "3de6eb4e573ec696c7c49a8fabf91de83d916668b773af94de43b83237e4cb147d64e1e2e3e4e5e6e7e86defc22f2f6edc4a2c6d6c9fe8c81f49e77e4b72d1fba53a4468c4907fd336d7545ccea3c92c36580395b9b8123a53de5fd984ddac04027422a1d4d941dc10389ad31e7ba6c63dc5e9c188db3aceea166e",
            ),
            (
                "none",
                2,
                false,
                false,
                0,
                0,
                0x91,
                "e673ed5a2c7e0e4ea78364a53c8822a9bd453857455c883775df0f55e779de566f93f1f2f3f4f5f6f7f82de07508515b873321eaf07241cc5d6c951ac30051ca9c60236e7131a3a91a2ffec7b0b0ae3b130dc426d2fccfee3a1b5f9f2beb83bb0b790f7b1ee33f0480e31a08ccac04e54cda6e",
            ),
            (
                "zero",
                1,
                false,
                false,
                0,
                0,
                0xa1,
                "5e7069aabd4b9b0241b1b35ae3c1a5c7dc16696b0c19ad368aa94fef52fa2ef80fd50102030405060708e627beab7955cf0ebd1f1dc58c8ef79fd32d3bcf3a15c1fe4b0cee3c7dd4ef560dc3ea7db508be33392451a4402d40a11b4cce56b9d2f3ad679321f269b0e707d02c2f7fc957ff094d",
            ),
            (
                "zero",
                2,
                true,
                true,
                0,
                8,
                0xb1,
                "4774fe5cc901ea4f81f2159909767a36cc9cd2dd0534e1d23784231d64257986375b111213141516171899cc7c5e051215a6c3b52746d8a9b5c68ddab7cae73c731b197c9780b11ff39121034be494b119289d53427da8a52ce812c17bb769e4332e27376482ad784d30b24118f698e406590f79b6fd31e9421e87",
            ),
            (
                "aes-128-cfb",
                1,
                true,
                true,
                0,
                8,
                0xc1,
                "075e4da330be5480ad9f872119b76e5d9d0a5ac86d4595fc17bc2e50a8ae3e80c8982122232425262728c2fafd7952fb3d1b25f49bade1d8a39bc71ca1c16fec189280ddc06245f5b2baab43c02f4db4517ad3be3e57f40860665b462b35086820bda347d59443f5c51a99ad60a364a3e85daf5a2108ce278674ba",
            ),
            (
                "aes-128-cfb",
                3,
                false,
                false,
                0,
                8,
                0xd1,
                "e4a175f7d030e96f7a6911b149326a62f004d06f6dcae1644ca489801523dd0c884c3132333435363738b5b9043a111a06f6e8e6de93d0f89635d864e727feb0747725cc12dcfe29cfdc2615995fb2576f6d33dd71b7e037efa70704ddf9772dc8e71cc7ed6847bdf53112a2",
            ),
            (
                "aes-128-cfb",
                1,
                false,
                false,
                1,
                8,
                0xe1,
                "56e8c2bc23bffa8fcc79da1aea97bcaa18f135e8b9352b6dea703a0a992a85b1a007f5a812304f4dbc939668b2657450dfdac3133bdd259e5d8d830646466aeea124a96dbe0cc88e4278d1232f20c32119",
            ),
            (
                "aes-128-gcm",
                1,
                true,
                false,
                1,
                0,
                0xf1,
                "56e8c2bc23bffa8fcc79da1aea97bcaa18e125f8a9253b7dfa602a1a893a95a1600d1c768615a9f4fc744cf9490526f789b8fbc65a4f4d75ff49d12b30daeeb4241684d4fe5f587b2e",
            ),
        ];

        let mut saw_zero_padding = false;
        let mut saw_nonzero_padding = false;
        let mut saw_legacy = false;
        for (
            cipher,
            command,
            global_padding,
            authenticated_length,
            alter_id,
            pad_len,
            tag,
            expected_hex,
        ) in vectors
        {
            let security = Security::parse(cipher).unwrap();
            let target = match command {
                CMD_TCP => RequestTarget::Tcp(dst.clone()),
                CMD_UDP => RequestTarget::Udp(dst.clone()),
                CMD_MUX => RequestTarget::Mux,
                other => panic!("unexpected vector command {other}"),
            };
            let cfg = VmessCfg::new(
                uuid,
                alter_id,
                security,
                RequestOptions {
                    global_padding,
                    authenticated_length,
                },
                clock.clone(),
            );
            let zeros = vec![0u8; pad_len];
            let mut rng = ScriptedRng::for_case(tag, pad_len, &zeros, alter_id == 0);
            let outbound = cfg.prepare_with_rng(target, &mut rng);
            let wire = cfg.handshake_with_rng(&outbound, &mut rng).unwrap();
            saw_zero_padding |= pad_len == 0;
            saw_nonzero_padding |= pad_len > 0;
            saw_legacy |= alter_id > 0;
            assert!(
                rng.is_exhausted(),
                "unconsumed RNG values for {cipher} cmd={command} alter={alter_id}"
            );
            assert_eq!(
                wire,
                decode_hex(expected_hex),
                "wire bytes drifted from upstream sing-vmess for {cipher} cmd={command} pad={global_padding} auth={authenticated_length} alter={alter_id}"
            );
        }
        assert!(saw_zero_padding && saw_nonzero_padding && saw_legacy);

        // Non-zero header padding bytes drawn from RNG are independently verified byte-for-byte
        // by opening the sealed wire length + header directly with AES-128-GCM and checking the
        // full plaintext layout, exact 8 padding bytes before FNV1a (reversing them fails), and FNV1a.
        let tcp_target = RequestTarget::Tcp(dst.clone());
        let cfg = VmessCfg::new(
            uuid,
            0,
            Security::Aes128Gcm,
            RequestOptions {
                global_padding: true,
                authenticated_length: false,
            },
            clock.clone(),
        );
        let nonzero_pad = [0xa1u8, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
        let mut rng_nz = ScriptedRng::for_case(0x21, 8, &nonzero_pad, true);
        let outbound_nz = cfg.prepare_with_rng(tcp_target.clone(), &mut rng_nz);
        let wire_nz = cfg.handshake_with_rng(&outbound_nz, &mut rng_nz).unwrap();
        assert!(rng_nz.is_exhausted());
        let zero_pad_wire = decode_hex(vectors[2].7);
        assert_eq!(wire_nz.len(), zero_pad_wire.len());
        assert_eq!(&wire_nz[..42], &zero_pad_wire[..42]);
        assert_ne!(&wire_nz[42..], &zero_pad_wire[42..]);

        let uuid_bytes = uuid::Uuid::parse_str(uuid).unwrap();
        let mut md5_hasher = Md5::new();
        md5_hasher.update(uuid_bytes.as_bytes());
        md5_hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let cmd_key: [u8; 16] = md5_hasher.finalize().into();
        let auth_id = &wire_nz[..16];
        let sealed_len = &wire_nz[16..34];
        let conn_nonce = &wire_nz[34..42];
        let sealed_hdr = &wire_nz[42..];

        let len_key = kdf(
            &cmd_key,
            "VMess Header AEAD Key_Length",
            &[auth_id, conn_nonce],
        );
        let len_nonce = kdf(
            &cmd_key,
            "VMess Header AEAD Nonce_Length",
            &[auth_id, conn_nonce],
        );
        let plain_len_bytes =
            open_aes_128_gcm(&len_key[..16], &len_nonce[..12], auth_id, sealed_len);
        assert_eq!(plain_len_bytes.len(), 2);
        let plain_len = usize::from(u16::from_be_bytes([plain_len_bytes[0], plain_len_bytes[1]]));

        let hdr_key = kdf(&cmd_key, "VMess Header AEAD Key", &[auth_id, conn_nonce]);
        let hdr_nonce = kdf(&cmd_key, "VMess Header AEAD Nonce", &[auth_id, conn_nonce]);
        let plain_hdr = open_aes_128_gcm(&hdr_key[..16], &hdr_nonce[..12], auth_id, sealed_hdr);
        assert_eq!(plain_hdr.len(), plain_len);

        let mut expected_plain = Vec::new();
        expected_plain.push(1); // version
        expected_plain.extend((0..16u8).map(|i| 0x41u8.wrapping_add(i))); // nonce
        expected_plain.extend((0..16u8).map(|i| 0x21u8.wrapping_add(i))); // key
        expected_plain.push(0x61); // response_header
        expected_plain.push(0x0d); // OPT_CHUNK_STREAM (0x01) | OPT_CHUNK_MASKING (0x04) | OPT_GLOBAL_PADDING (0x08)
        expected_plain.push((8 << 4) | 3); // padding_len = 8, security = AES-128-GCM (3)
        expected_plain.push(0); // reserved
        expected_plain.push(1); // CMD_TCP
        expected_plain.extend_from_slice(&443u16.to_be_bytes());
        expected_plain.push(2); // domain type
        expected_plain.push(11); // "example.com".len()
        expected_plain.extend_from_slice(b"example.com");
        expected_plain.extend_from_slice(&nonzero_pad);
        let expected_fnv = independent_fnv1a(&expected_plain);
        expected_plain.extend_from_slice(&expected_fnv.to_be_bytes());
        assert_eq!(plain_hdr, expected_plain);
        let pad_end = plain_hdr.len() - 4;
        assert_eq!(&plain_hdr[pad_end - 8..pad_end], &nonzero_pad);
        assert_eq!(&plain_hdr[pad_end..], &expected_fnv.to_be_bytes());

        // Negative proof 1: hoisting AuthID's 4-byte fill_bytes before padding_len's u32 draw
        // (even on ChaCha/MUX where pad_len == 0) fails immediately on the single ordered script.
        let hoisted_auth_panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let cfg_mux = VmessCfg::new(
                uuid,
                0,
                Security::Chacha20Poly1305,
                RequestOptions::default(),
                clock.clone(),
            );
            let mut rng = ScriptedRng::for_case(0x61, 0, &[], true);
            let _outbound = cfg_mux.prepare_with_rng(RequestTarget::Mux, &mut rng);
            let mut auth_rand = [0u8; 4];
            rng.fill(&mut auth_rand);
        }))
        .is_err();
        assert!(
            hoisted_auth_panicked,
            "hoisting AuthID fill_bytes(4) ahead of padding_len u32 must fail the ordered script"
        );

        // Negative proof 2: an extra RNG draw in default None/TCP fails immediately on the ordered script.
        let extra_none_draw_panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let cfg_none =
                    VmessCfg::new(uuid, 0, Security::None, RequestOptions::default(), clock);
                let mut rng = ScriptedRng::for_case(0x71, 0, &[], true);
                let outbound_none = cfg_none.prepare_with_rng(tcp_target.clone(), &mut rng);
                let _extra: u8 = rng.random();
                let _ = cfg_none.handshake_with_rng(&outbound_none, &mut rng);
            }))
            .is_err();
        assert!(
            extra_none_draw_panicked,
            "an extra RNG draw in None/TCP must fail the ordered script"
        );
    }

    #[test]
    fn aead_response_opener_locks_upstream_known_answer_bytes() {
        // Captured directly from upstream github.com/metacubex/sing-vmess v0.2.5
        // Service.NewConnection -> rawServerConn.writeResponse() for:
        // req_key = [0x11; 16], req_nonce = [0x22; 16], response_header = 0xab, option = 0x05.
        const SEALED_LEN_HEX: &str = "1ed5e218e618e8c5350363b980c93de5efa0";
        const SEALED_HDR_HEX: &str = "9110b5dc6ebd904e382700e574dcc216f2a50ee0";

        let resp_key: [u8; 16] = digest(&SHA256, &[0x11u8; 16]).as_ref()[..16]
            .try_into()
            .unwrap();
        let resp_iv: [u8; 16] = digest(&SHA256, &[0x22u8; 16]).as_ref()[..16]
            .try_into()
            .unwrap();
        let opener = HeaderAead::response(&resp_key, &resp_iv);
        let mut sealed_len = decode_hex(SEALED_LEN_HEX);
        assert_eq!(opener.open_length(&mut sealed_len).unwrap(), 4);

        let mut sealed_hdr = decode_hex(SEALED_HDR_HEX);
        opener.open_header(&mut sealed_hdr).unwrap();
        assert_eq!(&sealed_hdr[..4], &[0xab, 0x05, 0x00, 0x00]);

        let mut bad_tag = decode_hex(SEALED_HDR_HEX);
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert!(opener.open_header(&mut bad_tag).is_err());
    }
}
