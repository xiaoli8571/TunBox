use std::io;
use std::time::SystemTime;

use crate::util::unix_secs;

pub(crate) const META_LEN: usize = 32;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const MAX_OPEN_PAYLOAD: usize = 1024;
pub(crate) const MAX_PDU: usize = 32 * 1024;

pub(crate) const OPEN_REQUEST: u8 = 2;
pub(crate) const OPEN_RESPONSE: u8 = 3;
pub(crate) const CLOSE_REQUEST: u8 = 4;
pub(crate) const CLOSE_RESPONSE: u8 = 5;
pub(crate) const DATA_C2S: u8 = 6;
pub(crate) const DATA_S2C: u8 = 7;
pub(crate) const ACK_C2S: u8 = 8;
pub(crate) const ACK_S2C: u8 = 9;
pub(crate) const DATA_C2S_LOW: u8 = 10;
pub(crate) const DATA_S2C_LOW: u8 = 11;

pub(crate) struct Kinds {
    pub(crate) open_out: u8,
    pub(crate) open_in: u8,
    pub(crate) data_out: u8,
    pub(crate) data_in: u8,
    pub(crate) data_in_low: u8,
    pub(crate) ack_out: u8,
    pub(crate) ack_in: u8,
}

pub(crate) const CLIENT: Kinds = Kinds {
    open_out: OPEN_REQUEST,
    open_in: OPEN_RESPONSE,
    data_out: DATA_C2S,
    data_in: DATA_S2C,
    data_in_low: DATA_S2C_LOW,
    ack_out: ACK_C2S,
    ack_in: ACK_S2C,
};

#[cfg(feature = "server")]
pub(crate) const SERVER: Kinds = Kinds {
    open_out: OPEN_RESPONSE,
    open_in: OPEN_REQUEST,
    data_out: DATA_S2C,
    data_in: DATA_C2S,
    data_in_low: DATA_C2S_LOW,
    ack_out: ACK_S2C,
    ack_in: ACK_C2S,
};

pub(crate) fn is_session(kind: u8) -> bool {
    (OPEN_REQUEST..=CLOSE_RESPONSE).contains(&kind)
}

pub(crate) fn is_data_or_ack(kind: u8) -> bool {
    (DATA_C2S..=DATA_S2C_LOW).contains(&kind)
}

pub(crate) fn is_low_entropy(kind: u8) -> bool {
    kind == DATA_C2S_LOW || kind == DATA_S2C_LOW
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LowEntropyMeta {
    pub(crate) mode: u8,
    pub(crate) mask: u32,
    pub(crate) extracted_len: u16,
    pub(crate) rotation: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Meta {
    Session {
        kind: u8,
        id: u32,
        seq: u32,
        status: u8,
        payload_len: u16,
        suffix_len: u8,
    },
    Data {
        kind: u8,
        id: u32,
        seq: u32,
        unack: u32,
        window: u16,
        fragment: u8,
        prefix_len: u8,
        payload_len: u16,
        suffix_len: u8,
        low: LowEntropyMeta,
    },
}

/// The protocol's one clock, for key epochs and metadata stamps alike: the system's, as
/// `enfein/mieru` reads `time.Now` for both.
pub(crate) fn unix_now() -> i64 {
    i64::try_from(unix_secs(SystemTime::now())).unwrap_or(0)
}

fn minutes() -> u32 {
    u32::try_from(unix_now() / 60).unwrap_or(u32::MAX)
}

fn put(out: &mut [u8; META_LEN], at: usize, bytes: &[u8]) {
    if let Some(target) = out.get_mut(at..at + bytes.len()) {
        target.copy_from_slice(bytes);
    }
}

fn take<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(source) = from.get(at..at + N) {
        out.copy_from_slice(source);
    }
    out
}

impl Meta {
    pub(crate) fn encode(&self) -> [u8; META_LEN] {
        let mut out = [0u8; META_LEN];
        put(&mut out, 2, &minutes().to_be_bytes());
        match *self {
            Meta::Session {
                kind,
                id,
                seq,
                status,
                payload_len,
                suffix_len,
            } => {
                put(&mut out, 0, &[kind]);
                put(&mut out, 6, &id.to_be_bytes());
                put(&mut out, 10, &seq.to_be_bytes());
                put(&mut out, 14, &[status]);
                put(&mut out, 15, &payload_len.to_be_bytes());
                put(&mut out, 17, &[suffix_len]);
            }
            Meta::Data {
                kind,
                id,
                seq,
                unack,
                window,
                fragment,
                prefix_len,
                payload_len,
                suffix_len,
                low,
            } => {
                put(&mut out, 0, &[kind]);
                if is_low_entropy(kind) {
                    put(&mut out, 1, &[low.mode]);
                    put(&mut out, 25, &low.mask.to_be_bytes());
                    put(&mut out, 29, &low.extracted_len.to_be_bytes());
                    put(&mut out, 31, &[low.rotation]);
                }
                put(&mut out, 6, &id.to_be_bytes());
                put(&mut out, 10, &seq.to_be_bytes());
                put(&mut out, 14, &unack.to_be_bytes());
                put(&mut out, 18, &window.to_be_bytes());
                put(&mut out, 20, &[fragment, prefix_len]);
                put(&mut out, 22, &payload_len.to_be_bytes());
                put(&mut out, 24, &[suffix_len]);
            }
        }
        out
    }

    pub(crate) fn decode(raw: &[u8]) -> io::Result<Meta> {
        let kind = raw
            .first()
            .copied()
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if raw.len() != META_LEN {
            return Err(invalid("metadata length"));
        }
        // `pkg/protocol/metadata.go` takes a stamp one minute either side of its own.
        if minutes().abs_diff(u32::from_be_bytes(take(raw, 2))) > 1 {
            return Err(invalid("timestamp out of range"));
        }
        if is_session(kind) {
            let payload_len = u16::from_be_bytes(take(raw, 15));
            if usize::from(payload_len) > MAX_OPEN_PAYLOAD {
                return Err(invalid("session payload too large"));
            }
            return Ok(Meta::Session {
                kind,
                id: u32::from_be_bytes(take(raw, 6)),
                seq: u32::from_be_bytes(take(raw, 10)),
                status: take::<1>(raw, 14)[0],
                payload_len,
                suffix_len: take::<1>(raw, 17)[0],
            });
        }
        if !is_data_or_ack(kind) {
            return Err(invalid("unknown protocol type"));
        }
        let low = if is_low_entropy(kind) {
            LowEntropyMeta {
                mode: take::<1>(raw, 1)[0],
                mask: u32::from_be_bytes(take(raw, 25)),
                extracted_len: u16::from_be_bytes(take(raw, 29)),
                rotation: take::<1>(raw, 31)[0],
            }
        } else {
            LowEntropyMeta::default()
        };
        Ok(Meta::Data {
            kind,
            id: u32::from_be_bytes(take(raw, 6)),
            seq: u32::from_be_bytes(take(raw, 10)),
            unack: u32::from_be_bytes(take(raw, 14)),
            window: u16::from_be_bytes(take(raw, 18)),
            fragment: take::<1>(raw, 20)[0],
            prefix_len: take::<1>(raw, 21)[0],
            payload_len: u16::from_be_bytes(take(raw, 22)),
            suffix_len: take::<1>(raw, 24)[0],
            low,
        })
    }
}

/// Whether the opening segment goes out empty, its data following in data segments.
pub(crate) fn separate_open(low_entropy: bool, len: usize) -> bool {
    low_entropy || len > MAX_OPEN_PAYLOAD
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("mieru: {message}"))
}

#[cfg(test)]
mod stamp_tests {
    use super::*;

    #[test]
    fn a_segment_stamped_more_than_a_minute_off_is_refused() {
        let session = Meta::Session {
            kind: OPEN_REQUEST,
            id: 1,
            seq: 0,
            status: 0,
            payload_len: 0,
            suffix_len: 0,
        };
        let data = Meta::Data {
            kind: DATA_C2S,
            id: 1,
            seq: 0,
            unack: 0,
            window: 0,
            fragment: 0,
            prefix_len: 0,
            payload_len: 0,
            suffix_len: 0,
            low: LowEntropyMeta::default(),
        };
        for meta in [session, data] {
            for (offset, accepted) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
                // A sample the clock's minute turned under is taken again.
                let decoded = loop {
                    let mut raw = meta.encode();
                    let now = minutes();
                    let stamp = now.checked_add_signed(offset).unwrap();
                    put(&mut raw, 2, &stamp.to_be_bytes());
                    let decoded = Meta::decode(&raw).is_ok();
                    if minutes() == now {
                        break decoded;
                    }
                };
                assert_eq!(decoded, accepted, "{meta:?} {offset}");
            }
        }
    }
}
