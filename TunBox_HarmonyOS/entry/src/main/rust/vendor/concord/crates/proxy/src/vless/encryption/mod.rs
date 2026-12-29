mod crypto;
mod handshake;
mod kdf;
mod mask;
mod padding;
mod record;
#[cfg(feature = "server")]
mod server;
mod wire;

use std::fmt::Display;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use base64::Engine;
#[cfg(test)]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use concord_common::BoxStream;
use concord_tls::aes_gcm_hardware;

use crate::ctx::BuildError;
use padding::Padding;
pub(super) use record::{Encrypted, EncryptedRead, EncryptedWrite};
#[cfg(feature = "server")]
pub(crate) use server::Server;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    XorPub,
    Random,
}

enum PublicKey {
    X25519([u8; wire::X25519_KEY_LEN]),
    MlKem(EncapsulationKey),
}

struct Relay {
    key: PublicKey,
    bytes: Vec<u8>,
    hash: [u8; wire::HASH32_LEN],
}

#[derive(Clone)]
struct Ticket {
    expires: Instant,
    pfs: [u8; 64],
    bytes: [u8; 16],
}

pub(super) struct Client {
    relays: Vec<Relay>,
    mode: Mode,
    resume: bool,
    padding: Padding,
    ticket: Mutex<Option<Ticket>>,
}

fn invalid(error: impl Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("VLESS encryption: {error}"),
    )
}

impl Client {
    pub(super) fn parse(value: &str) -> Result<Option<Arc<Self>>, BuildError> {
        if matches!(value, "" | "none") {
            return Ok(None);
        }
        Self::parse_enabled(value)
            .map(|c| Some(Arc::new(c)))
            .map_err(|e| BuildError::invalid(e.to_string()))
    }

    fn parse_enabled(value: &str) -> io::Result<Self> {
        let parts: Vec<_> = value.split('.').collect();
        let ["mlkem768x25519plus", mode, rtt, segments @ ..] = parts.as_slice() else {
            return Err(invalid("invalid encryption value"));
        };
        if segments.is_empty() {
            return Err(invalid("invalid encryption value"));
        }
        let mode = parse_mode(mode)?;
        let resume = match *rtt {
            "1rtt" => false,
            "0rtt" => true,
            _ => return Err(invalid("invalid RTT mode")),
        };
        let mut relays = Vec::new();
        let mut padding = Vec::new();
        for part in segments {
            if part.len() < 20 {
                padding.push(*part);
                continue;
            }
            let bytes = decode_raw_url_base64(part)?;
            let key = match bytes.len() {
                wire::X25519_KEY_LEN => PublicKey::X25519(
                    <[u8; wire::X25519_KEY_LEN]>::try_from(bytes.as_slice()).map_err(invalid)?,
                ),
                wire::MLKEM768_EK_LEN => PublicKey::MlKem(parse_mlkem_public(&bytes)?),
                _ => return Err(invalid("invalid public key length")),
            };
            relays.push(Relay {
                key,
                hash: *blake3::hash(&bytes).as_bytes(),
                bytes,
            });
        }
        if relays.is_empty() {
            return Err(invalid("empty public keys"));
        }
        Ok(Self {
            relays,
            mode,
            resume,
            padding: Padding::parse(&padding)?,
            ticket: Mutex::new(None),
        })
    }

    pub(super) async fn handshake(self: &Arc<Self>, io: BoxStream) -> io::Result<Encrypted> {
        self.handshake_with_cipher(io, aes_gcm_hardware()).await
    }

    fn invalidate(&self, pfs: &[u8; 64]) {
        let mut cache = concord_common::sync::lock(&self.ticket);
        if cache.as_ref().is_some_and(|ticket| &ticket.pfs == pfs) {
            *cache = None;
        }
    }
}

fn parse_mode(mode: &str) -> io::Result<Mode> {
    match mode {
        "native" => Ok(Mode::Native),
        "xorpub" => Ok(Mode::XorPub),
        "random" => Ok(Mode::Random),
        _ => Err(invalid("invalid appearance mode")),
    }
}

fn decode_raw_url_base64(part: &str) -> io::Result<Vec<u8>> {
    let decoder = GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    let encoded: Vec<_> = part
        .bytes()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    decoder.decode(encoded).map_err(invalid)
}

fn parse_mlkem_public(bytes: &[u8]) -> io::Result<EncapsulationKey> {
    let encoded: &[u8; 1184] = bytes.try_into().map_err(invalid)?;
    let (coefficients, _) = encoded.split_at(1152);
    if coefficients
        .as_chunks::<3>()
        .0
        .iter()
        .any(|&[lo, mid, hi]| {
            let a = u16::from(lo) | (u16::from(mid & 15) << 8);
            let b = u16::from(mid >> 4) | (u16::from(hi) << 4);
            a >= 3329 || b >= 3329
        })
    {
        return Err(invalid("non-canonical ML-KEM-768 public key"));
    }
    EncapsulationKey::new(&ML_KEM_768, bytes).map_err(invalid)
}

#[cfg(test)]
mod tests;
