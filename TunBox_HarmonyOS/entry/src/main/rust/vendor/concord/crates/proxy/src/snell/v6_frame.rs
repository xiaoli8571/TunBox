use concord_config::protocol::{SnellV6Mode, snell_v6};
use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use bytes::BytesMut;
use concord_common::stream_buffer::BufferRequirements;

use super::codec::{Decode, Encode};
use super::frame::{Chunk, derive};
use super::v6_profile::Profile;
use crate::util::{invalid_data, unix_secs};

const MAX_PAYLOAD: usize = 0xffff;
const HEADER: usize = 7;
const TAG: usize = 16;
const SALT: usize = 16;

/// Only the default mode shapes its records, by a profile drawn from the PSK.
#[derive(Clone)]
pub(crate) enum Mode {
    Default(Arc<Profile>),
    Unshaped,
    Raw,
}

impl Mode {
    pub(crate) fn new(psk: &str, mode: &str) -> io::Result<Self> {
        Ok(
            match snell_v6(psk, mode).map_err(|err| invalid_data(&err.to_string()))? {
                SnellV6Mode::Default => Self::Default(Arc::new(Profile::new(psk.as_bytes()))),
                SnellV6Mode::Unshaped => Self::Unshaped,
                SnellV6Mode::UnsafeRaw => Self::Raw,
            },
        )
    }

    fn profile(&self) -> Option<&Profile> {
        match self {
            Self::Default(profile) => Some(profile),
            Self::Unshaped | Self::Raw => None,
        }
    }

    fn is_raw(&self) -> bool {
        matches!(self, Self::Raw)
    }
}

struct Aead {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Aead {
    fn new(psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let key = UnboundKey::new(&AES_128_GCM, &derive(psk, salt, 16)?)
            .map_err(|_| io::Error::other("snell v6 key"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
            nonce: [0; 12],
        })
    }
    fn step(&mut self) -> Nonce {
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        nonce
    }
    fn seal(&mut self, data: &mut [u8], aad: &[u8]) -> io::Result<()> {
        let len = data
            .len()
            .checked_sub(TAG)
            .ok_or_else(|| invalid_data("snell v6 tag space"))?;
        let (plain, tag_space) = data.split_at_mut(len);
        let nonce = self.step();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), plain)
            .map_err(|_| io::Error::other("snell v6 seal"))?;
        tag_space.copy_from_slice(tag.as_ref());
        Ok(())
    }
    fn open<'a>(&mut self, data: &'a mut [u8], aad: &[u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.step();
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map_err(|_| invalid_data("snell v6 authentication failed"))
    }
}

pub(crate) struct Sealer(SendState);

enum SendState {
    Raw,
    Encrypted(Encrypted),
}

struct Encrypted {
    shape: Option<Shape>,
    aead: Aead,
    salt: [u8; SALT],
    salt_sent: bool,
}

struct Shape {
    profile: Arc<Profile>,
    seq: u32,
    chunk: usize,
    last_write: u64,
}

impl Sealer {
    pub(crate) fn new(mode: Mode, psk: &[u8]) -> io::Result<Self> {
        let shape = match mode {
            Mode::Default(profile) => Some(Shape {
                profile,
                seq: 0,
                chunk: 0,
                last_write: 0,
            }),
            Mode::Unshaped => None,
            Mode::Raw => return Ok(Self(SendState::Raw)),
        };
        let mut salt = [0; SALT];
        rand::fill(&mut salt[..]);
        Ok(Self(SendState::Encrypted(Encrypted {
            shape,
            aead: Aead::new(psk, &salt)?,
            salt,
            salt_sent: false,
        })))
    }

    #[cfg(test)]
    pub(super) fn set_test_salt(&mut self, psk: &[u8], salt: [u8; SALT]) -> io::Result<()> {
        if let SendState::Encrypted(state) = &mut self.0 {
            state.aead = Aead::new(psk, &salt)?;
            state.salt = salt;
        }
        Ok(())
    }

    fn limit_at(&mut self, now: u64) -> usize {
        match &mut self.0 {
            SendState::Raw => MAX_PAYLOAD,
            SendState::Encrypted(state) => state
                .shape
                .as_mut()
                .map_or(MAX_PAYLOAD, |shape| shape.limit_at(now)),
        }
    }

    fn record(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Err(invalid_data("snell v6 payload too large"));
        }
        match &mut self.0 {
            SendState::Raw => {
                out.extend_from_slice(&record_header(0, payload.len()));
                out.extend_from_slice(payload);
                Ok(())
            }
            SendState::Encrypted(state) => state.record(out, payload),
        }
    }
}

fn record_header(padding: usize, payload: usize) -> [u8; HEADER] {
    let [pad0, pad1] = (padding as u16).to_be_bytes();
    let [len0, len1] = (payload as u16).to_be_bytes();
    [4, 0, 0, pad0, pad1, len0, len1]
}

impl Shape {
    fn limit_at(&mut self, now: u64) -> usize {
        let p = &self.profile;
        if self.last_write == 0
            || now.saturating_sub(self.last_write) > p.idle_reset
            || self.chunk == 0
        {
            self.chunk = p.chunk_initial;
        }
        let mut limit = p.payload_limit(self.seq, self.chunk);
        if self.seq == 0 {
            limit = limit.min(p.first_cap);
        }
        self.chunk = p.next_chunk(self.chunk);
        self.last_write = now;
        limit.clamp(1, MAX_PAYLOAD)
    }
}

impl Encrypted {
    fn record(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
        let shape = self.shape.as_ref();
        let salt_len = if self.salt_sent {
            0
        } else {
            shape.map_or(SALT, |shape| shape.profile.salt_len)
        };
        let prefix_len = shape.map_or(0, |shape| shape.profile.prefix_len(shape.seq));
        let pad_len = shape.map_or(0, |shape| {
            shape
                .profile
                .padding_len(shape.seq, payload.len(), prefix_len, salt_len)
        });
        let body_len = payload.len() + if payload.is_empty() { 0 } else { TAG };
        let start = out.len();
        out.resize(
            start + salt_len + prefix_len + HEADER + TAG + pad_len + body_len,
            0,
        );
        let record = out.get_mut(start..).unwrap_or_default();
        let (salt, rest) = record.split_at_mut(salt_len);
        let (prefix, rest) = rest.split_at_mut(prefix_len);
        let (head, rest) = rest.split_at_mut(HEADER + TAG);
        let (pad, body) = rest.split_at_mut(pad_len);
        if let Some(Shape {
            profile: p, seq, ..
        }) = shape
        {
            if salt_len > 0 {
                p.fill(u32::MAX, salt);
                p.put_salt(&self.salt, salt);
            }
            p.fill(*seq, prefix);
            p.fill(*seq, pad);
        } else if salt_len > 0 {
            salt.copy_from_slice(&self.salt);
        }
        head.split_at_mut(HEADER)
            .0
            .copy_from_slice(&record_header(pad_len, payload.len()));
        self.aead.seal(head, prefix)?;
        if !payload.is_empty() {
            body.split_at_mut(payload.len()).0.copy_from_slice(payload);
            self.aead.seal(body, pad)?;
            if let Some(Shape { profile, seq, .. }) = shape {
                profile.interleave(*seq, pad, body);
            }
        }
        self.salt_sent = true;
        if let Some(shape) = &mut self.shape {
            shape.seq = shape.seq.wrapping_add(1);
        }
        Ok(())
    }
}

impl Encode for Sealer {
    fn seal_stream(&mut self, out: &mut Vec<u8>, mut data: &[u8]) -> io::Result<()> {
        let now = unix_secs(SystemTime::now());
        while !data.is_empty() {
            let take = self.limit_at(now).min(data.len());
            let (chunk, rest) = data.split_at(take);
            self.record(out, chunk)?;
            data = rest;
        }
        Ok(())
    }
    fn seal_chunk(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        self.limit_at(unix_secs(SystemTime::now()));
        self.record(out, data)
    }
    fn seal_zero(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.seal_chunk(out, &[])
    }
    fn write_requirements(&self) -> BufferRequirements {
        BufferRequirements::default()
    }
}

struct Header {
    padding: usize,
    payload: usize,
    seq: u32,
}

impl Header {
    fn body_len(&self, mode: &Mode) -> usize {
        self.padding
            + self.payload
            + if self.payload > 0 && !mode.is_raw() {
                TAG
            } else {
                0
            }
    }
}

pub(crate) struct Opener {
    mode: Mode,
    psk: Vec<u8>,
    aead: Option<Aead>,
    #[cfg(feature = "server")]
    salt: Option<[u8; SALT]>,
    pending: Option<Header>,
    seq: u32,
}

impl Opener {
    pub(crate) fn new(mode: Mode, psk: &[u8]) -> Self {
        Self {
            mode,
            psk: psk.to_vec(),
            aead: None,
            #[cfg(feature = "server")]
            salt: None,
            pending: None,
            seq: 0,
        }
    }

    fn salt_len(&self) -> usize {
        self.mode.profile().map_or(SALT, |p| p.salt_len)
    }

    fn prefix_len(&self) -> usize {
        self.mode.profile().map_or(0, |p| p.prefix_len(self.seq))
    }

    fn header_len(&self) -> usize {
        self.prefix_len() + HEADER + if self.mode.is_raw() { 0 } else { TAG }
    }

    fn init(&mut self, input: &mut BytesMut) -> io::Result<bool> {
        if self.mode.is_raw() || self.aead.is_some() {
            return Ok(true);
        }
        let len = self.salt_len();
        if input.len() < len {
            return Ok(false);
        }
        let block = input.split_to(len);
        let salt = if let Some(p) = self.mode.profile() {
            p.salt(&block)
        } else {
            block.first_chunk::<SALT>().copied().unwrap_or_default()
        };
        #[cfg(feature = "server")]
        {
            self.salt = Some(salt);
        }
        self.aead = Some(Aead::new(&self.psk, &salt)?);
        Ok(true)
    }

    fn header(&mut self, input: &mut BytesMut) -> io::Result<bool> {
        let prefix_len = self.prefix_len();
        let size = self.header_len();
        if input.len() < size {
            return Ok(false);
        }
        let mut head = input.split_to(size);
        let (prefix, sealed) = head.split_at_mut(prefix_len);
        let plain = if let Some(aead) = &mut self.aead {
            aead.open(sealed, prefix)?
        } else {
            sealed
        };
        let Some(&[kind, z0, z1, pad0, pad1, len0, len1]) = plain.first_chunk::<HEADER>() else {
            return Err(invalid_data("snell v6 short record header"));
        };
        if kind != 4 || (!matches!(self.mode, Mode::Default(_)) && (z0 != 0 || z1 != 0)) {
            return Err(invalid_data("snell v6 invalid record header"));
        }
        let padding = usize::from(u16::from_be_bytes([pad0, pad1]));
        let payload = usize::from(u16::from_be_bytes([len0, len1]));
        if !matches!(self.mode, Mode::Default(_)) && padding != 0 {
            return Err(invalid_data("snell v6 unexpected record padding"));
        }
        self.pending = Some(Header {
            padding,
            payload,
            seq: self.seq,
        });
        self.seq = self.seq.wrapping_add(1);
        Ok(true)
    }
}

impl Decode for Opener {
    fn at_chunk_boundary(&self) -> bool {
        self.pending.is_none()
    }
    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; SALT]> {
        self.salt
    }
    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize {
        let need = if !self.mode.is_raw() && self.aead.is_none() {
            self.salt_len()
        } else if let Some(head) = &self.pending {
            head.body_len(&self.mode)
        } else {
            self.header_len()
        };
        need.saturating_sub(buffered).max(1)
    }
    fn open(&mut self, input: &mut BytesMut, plain: &mut BytesMut) -> io::Result<Option<Chunk>> {
        if !self.init(input)? {
            return Ok(None);
        }
        if self.pending.is_none() && !self.header(input)? {
            return Ok(None);
        }
        let Some(head) = &self.pending else {
            return Ok(None);
        };
        let len = head.body_len(&self.mode);
        if input.len() < len {
            return Ok(None);
        }
        let mut body = input.split_to(len);
        let (pad, sealed) = body.split_at_mut(head.padding);
        let chunk = if head.payload == 0 {
            Chunk::Zero
        } else {
            if let Some(p) = self.mode.profile() {
                p.interleave(head.seq, pad, sealed);
            }
            let data = if let Some(aead) = &mut self.aead {
                aead.open(sealed, pad)?
            } else {
                sealed
            };
            plain.extend_from_slice(data);
            Chunk::Data
        };
        self.pending = None;
        Ok(Some(chunk))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shaped_schedule_resets_only_after_the_profile_idle_seconds() -> io::Result<()> {
        let psk = b"snell-v6-test-psk-0123456789";
        let p = Arc::new(Profile::new(psk));
        let mut sealer = Sealer::new(Mode::Default(p.clone()), psk)?;
        assert_eq!(
            sealer.limit_at(100),
            p.payload_limit(0, p.chunk_initial).min(p.first_cap)
        );
        sealer.record(&mut Vec::new(), b"first")?;
        assert_eq!(
            sealer.limit_at(100 + p.idle_reset),
            p.payload_limit(1, p.next_chunk(p.chunk_initial))
        );
        sealer.record(&mut Vec::new(), b"second")?;
        assert_eq!(
            sealer.limit_at(101 + p.idle_reset * 2),
            p.payload_limit(2, p.chunk_initial)
        );
        Ok(())
    }
}
