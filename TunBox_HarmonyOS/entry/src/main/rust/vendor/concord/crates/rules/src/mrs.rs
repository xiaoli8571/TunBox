//! The `.mrs` container: a zstd stream holding a header and a domain or IP-CIDR set.

use std::io::Read;

use concord_common::budget::{
    BoundedReader, BudgetExceeded, DEFAULT_MRS_INFLATE_LIMIT, max_slice_bytes,
};
use concord_common::cidr::IpCidrSet;
use concord_common::zstd::FrameReader;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::cidr_set;
use crate::domain_set::DomainSet;
use crate::error::FormatError;

pub const MAGIC: [u8; 4] = [b'M', b'R', b'S', 1];
/// The two behaviors an `.mrs` file can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MrsBehavior {
    Domain,
    IpCidr,
}

impl MrsBehavior {
    fn byte(self) -> u8 {
        match self {
            MrsBehavior::Domain => 0,
            MrsBehavior::IpCidr => 1,
        }
    }
}

#[derive(Debug)]
pub enum MrsPayload {
    Domain(DomainSet),
    IpCidr(IpCidrSet),
}

#[derive(Debug)]
pub struct Mrs {
    pub count: u64,
    pub payload: MrsPayload,
}

pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, at: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.at
    }

    pub(crate) fn position(&self) -> usize {
        self.at
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .at
            .checked_add(len)
            .ok_or_else(|| FormatError::new("unexpected EOF"))?;
        let out = self
            .buf
            .get(self.at..end)
            .ok_or_else(|| FormatError::new("unexpected EOF"))?;
        self.at = end;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.bytes(1)?.first().copied().unwrap_or(0))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, FormatError> {
        let raw: [u8; 8] = self
            .bytes(8)?
            .try_into()
            .map_err(|_| FormatError::new("unexpected EOF"))?;
        Ok(u64::from_be_bytes(raw))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, FormatError> {
        Ok(self.u64()? as i64)
    }

    /// An entry count, which a payload always makes at least one.
    pub(crate) fn count(&mut self) -> Result<usize, FormatError> {
        usize::try_from(self.i64()?)
            .ok()
            .filter(|&count| count >= 1)
            .ok_or_else(|| FormatError::new("length is invalid"))
    }

    pub(crate) fn array16(&mut self) -> Result<[u8; 16], FormatError> {
        self.bytes(16)?
            .try_into()
            .map_err(|_| FormatError::new("unexpected EOF"))
    }
}

pub fn is_zstd(buf: &[u8]) -> bool {
    buf.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) || matches!(buf, [0x50..=0x5F, 0x2A, 0x4D, 0x18, ..])
}

fn read_err(err: std::io::Error) -> FormatError {
    if let Some(exceeded) = BudgetExceeded::from_io(&err) {
        return FormatError::Budget(exceeded);
    }
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return FormatError::new("unexpected EOF");
    }
    FormatError::new(err.to_string())
}

/// Reads an `.mrs` file whose header must declare `expected`, enforcing the default inflate cap.
pub fn decode(buf: &[u8], expected: MrsBehavior) -> Result<Mrs, FormatError> {
    decode_bounded(buf, expected, DEFAULT_MRS_INFLATE_LIMIT)
}

/// Reads an `.mrs` file whose header must declare `expected`, capping ruzstd's internal
/// window at `min(128 MiB, max_uncompressed)` and capping declared frame size and actual
/// uncompressed output at `min(max_uncompressed, isize::MAX)`.
pub fn decode_bounded(
    buf: &[u8],
    expected: MrsBehavior,
    max_uncompressed: u64,
) -> Result<Mrs, FormatError> {
    read(buf, Some(expected), max_uncompressed)
}

/// As `decode_bounded`, for whichever behavior the header declares.
pub fn decode_any_bounded(buf: &[u8], max_uncompressed: u64) -> Result<Mrs, FormatError> {
    read(buf, None, max_uncompressed)
}

fn read(
    buf: &[u8],
    expected: Option<MrsBehavior>,
    max_uncompressed: u64,
) -> Result<Mrs, FormatError> {
    let output_limit = max_uncompressed.min(max_slice_bytes());
    let window_limit = DEFAULT_MRS_INFLATE_LIMIT.min(output_limit);
    let frames = FrameReader::new(buf, window_limit, output_limit);
    let mut reader = BoundedReader::new(frames, output_limit);
    let mut header = [0u8; 4 + 1 + 8 + 8];
    reader.read_exact(&mut header).map_err(read_err)?;
    let mut cur = Cursor::new(&header);
    if cur.bytes(4)? != MAGIC {
        return Err(FormatError::new("invalid MrsMagic bytes"));
    }
    let declared = cur.u8()?;
    let behavior = [MrsBehavior::Domain, MrsBehavior::IpCidr]
        .into_iter()
        .find(|behavior| behavior.byte() == declared)
        .filter(|&behavior| expected.is_none_or(|expected| expected == behavior))
        .ok_or_else(|| FormatError::new("invalid behavior"))?;
    let count = cur.i64()?;
    let extra = cur.i64()?;
    if extra < 0 {
        return Err(FormatError::new("length is invalid"));
    }
    let extra = extra as u64;
    if extra > reader.budget().remaining() {
        return Err(FormatError::Budget(reader.budget().exceeded(extra)));
    }
    if extra > 0 {
        let skipped = std::io::copy(&mut (&mut reader).take(extra), &mut std::io::sink())
            .map_err(read_err)?;
        if skipped < extra {
            return Err(FormatError::new("unexpected EOF"));
        }
    }
    let mut body = Vec::new();
    reader.read_to_end(&mut body).map_err(read_err)?;
    let (payload, consumed) = match behavior {
        MrsBehavior::Domain => {
            DomainSet::read_bin(&body).map(|(s, n)| (MrsPayload::Domain(s), n))?
        }
        MrsBehavior::IpCidr => {
            cidr_set::read_bin(&body).map(|(s, n)| (MrsPayload::IpCidr(s), n))?
        }
    };
    if consumed != body.len() {
        return Err(FormatError::new("trailing bytes in MRS payload"));
    }
    Ok(Mrs {
        count: u64::try_from(count).unwrap_or(0),
        payload,
    })
}

pub fn encode(count: u64, payload: &MrsPayload) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&MAGIC);
    let behavior = match payload {
        MrsPayload::Domain(_) => MrsBehavior::Domain,
        MrsPayload::IpCidr(_) => MrsBehavior::IpCidr,
    };
    raw.push(behavior.byte());
    raw.extend_from_slice(&(count as i64).to_be_bytes());
    raw.extend_from_slice(&0i64.to_be_bytes());
    match payload {
        MrsPayload::Domain(set) => set.write_bin(&mut raw),
        MrsPayload::IpCidr(set) => cidr_set::write_bin(set, &mut raw),
    }
    compress_to_vec(raw.as_slice(), CompressionLevel::Fastest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain_set::DomainSetBuilder;
    use ruzstd::decoding::FrameDecoder;

    #[test]
    fn domain_file_round_trips() {
        let mut builder = DomainSetBuilder::new();
        builder.insert("+.example.com").unwrap();
        builder.insert("exact.org").unwrap();
        let set = builder.build().unwrap();
        let bytes = encode(2, &MrsPayload::Domain(set));
        assert!(is_zstd(&bytes));
        let read = decode(&bytes, MrsBehavior::Domain).unwrap();
        assert_eq!(read.count, 2);
        let MrsPayload::Domain(set) = read.payload else {
            panic!("not a domain set");
        };
        assert!(set.has("www.example.com") && set.has("exact.org"));
        assert!(!set.has("www.exact.org"));
    }

    #[test]
    fn ip_file_round_trips() {
        let mut set = IpCidrSet::new();
        assert!(set.add_str("10.0.0.0/8"));
        assert!(set.add_str("2001:db8::/32"));
        set.merge();
        let bytes = encode(2, &MrsPayload::IpCidr(set));
        let read = decode(&bytes, MrsBehavior::IpCidr).unwrap();
        let MrsPayload::IpCidr(set) = read.payload else {
            panic!("not an ip set");
        };
        assert!(set.contains("10.1.2.3".parse().unwrap()));
        assert!(set.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn behavior_mismatch_and_garbage_are_errors() {
        let mut set = IpCidrSet::new();
        set.add_str("10.0.0.0/8");
        set.merge();
        let bytes = encode(1, &MrsPayload::IpCidr(set));
        assert_eq!(
            decode(&bytes, MrsBehavior::Domain).unwrap_err().to_string(),
            "invalid behavior"
        );
        assert!(decode(b"(\xb5/\xfdgarbage", MrsBehavior::Domain).is_err());
        assert!(decode(b"", MrsBehavior::Domain).is_err());
    }

    #[test]
    fn decode_bounded_rejects_oversized_window_and_streaming_body_and_bad_magic() {
        // 1. Tiny valid MRS payload (well under 4 KiB uncompressed) whose zstd frame declares a
        //    128 KiB window (> 4 KiB) is rejected specifically by the frame window cap.
        let mut builder = DomainSetBuilder::new();
        builder.insert("one.example.com").unwrap();
        let encoded = encode(1, &MrsPayload::Domain(builder.build().unwrap()));
        let win_err = decode_bounded(&encoded, MrsBehavior::Domain, 4096).unwrap_err();
        assert!(
            win_err.to_string().contains("length limit exceeded")
                && win_err.to_string().contains("4096"),
            "{win_err}"
        );

        // 2. Streaming frame without frame_content_size whose window (128 KiB) fits within budget
        //    (160 KiB) but whose actual valid MRS output exceeds 160 KiB is rejected on output.
        let mut large_raw = Vec::new();
        large_raw.extend_from_slice(&MAGIC);
        large_raw.push(MrsBehavior::Domain.byte());
        large_raw.extend_from_slice(&0i64.to_be_bytes());
        large_raw.extend_from_slice(&0i64.to_be_bytes());
        large_raw.resize(220 * 1024, 0);
        let large_zstd = compress_to_vec(large_raw.as_slice(), CompressionLevel::Fastest);
        let out_err = decode_bounded(&large_zstd, MrsBehavior::Domain, 160 * 1024).unwrap_err();
        assert!(
            out_err.to_string().contains("length limit exceeded")
                && out_err.to_string().contains(&(160 * 1024).to_string()),
            "{out_err}"
        );

        // 3. Streaming frame without frame_content_size: bad magic fails at 21-byte header.
        let mut bad_raw = vec![0u8; 256 * 1024];
        bad_raw[..4].copy_from_slice(b"NOPE");
        let compressed = compress_to_vec(bad_raw.as_slice(), CompressionLevel::Fastest);
        let magic_err = decode_bounded(&compressed, MrsBehavior::Domain, 512 * 1024).unwrap_err();
        assert!(
            magic_err.to_string().contains("invalid MrsMagic bytes"),
            "{magic_err}"
        );

        // 4. Window fits within cap (1 KiB <= 160 KiB) but declared frame_content_size (220 KiB)
        //    exceeds budget (160 KiB): rejected at header with typed BudgetExceeded source.
        let mut declared_too_large = vec![0x28, 0xB5, 0x2F, 0xFD, 0x80, 0x00];
        declared_too_large.extend_from_slice(&(220u32 * 1024).to_le_bytes());
        let decl_err =
            decode_bounded(&declared_too_large, MrsBehavior::Domain, 160 * 1024).unwrap_err();
        assert!(
            matches!(
                decl_err,
                FormatError::Budget(BudgetExceeded {
                    limit: 163_840,
                    attempted: 225_280,
                })
            ),
            "{decl_err}"
        );
        assert!(std::error::Error::source(&decl_err).is_some());

        // 5. Explicit large size-limit (512 MiB) never raises window above baseline 128 MiB.
        let mut huge_window = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 18 << 3]; // window = 256 MiB
        huge_window.extend_from_slice(&[0u8; 4]);
        let cap_err =
            decode_bounded(&huge_window, MrsBehavior::Domain, 512 * 1024 * 1024).unwrap_err();
        let baseline_window = FrameDecoder::new().max_window_size();
        assert!(
            matches!(
                cap_err,
                FormatError::Budget(BudgetExceeded {
                    limit,
                    attempted: 268_435_456,
                }) if limit == baseline_window
            ),
            "{cap_err}"
        );
    }

    fn raw_mrs(count: u64, payload: &MrsPayload) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&MAGIC);
        let behavior = match payload {
            MrsPayload::Domain(_) => MrsBehavior::Domain,
            MrsPayload::IpCidr(_) => MrsBehavior::IpCidr,
        };
        raw.push(behavior.byte());
        raw.extend_from_slice(&(count as i64).to_be_bytes());
        raw.extend_from_slice(&0i64.to_be_bytes());
        match payload {
            MrsPayload::Domain(set) => set.write_bin(&mut raw),
            MrsPayload::IpCidr(set) => cidr_set::write_bin(set, &mut raw),
        }
        raw
    }

    fn skippable_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn decode_handles_multiframe_skippable_checksum_budget_and_trailing_bytes() {
        let mut builder = DomainSetBuilder::new();
        builder.insert("+.example.com").unwrap();
        builder.insert("exact.org").unwrap();
        let raw = raw_mrs(2, &MrsPayload::Domain(builder.build().unwrap()));
        let split = raw.len() / 2;

        // 1. Multi-frame stream with leading, interleaved, and trailing skippable frames.
        let mut multi = skippable_frame(b"lead");
        multi.extend_from_slice(&compress_to_vec(&raw[..split], CompressionLevel::Fastest));
        multi.extend_from_slice(&skippable_frame(b"mid"));
        multi.extend_from_slice(&compress_to_vec(&raw[split..], CompressionLevel::Fastest));
        multi.extend_from_slice(&skippable_frame(b"end"));
        assert!(is_zstd(&multi));
        let decoded = decode(&multi, MrsBehavior::Domain).unwrap();
        assert_eq!(decoded.count, 2);
        let MrsPayload::Domain(set) = decoded.payload else {
            panic!("not a domain set");
        };
        assert!(set.has("www.example.com") && set.has("exact.org"));

        // 2. Corrupted content checksum in a frame is rejected.
        let mut bad_checksum = compress_to_vec(raw.as_slice(), CompressionLevel::Fastest);
        *bad_checksum.last_mut().unwrap() ^= 0xff;
        let cksum_err = decode(&bad_checksum, MrsBehavior::Domain).unwrap_err();
        assert!(
            cksum_err.to_string().contains("checksum"),
            "expected checksum error, got {cksum_err}"
        );

        // 3. Compressed trailing garbage after a valid frame is rejected.
        let mut trailing_compressed = compress_to_vec(raw.as_slice(), CompressionLevel::Fastest);
        trailing_compressed.extend_from_slice(b"junk");
        assert!(decode(&trailing_compressed, MrsBehavior::Domain).is_err());

        // 4. Truncated skippable frame is rejected.
        let mut truncated_skip = compress_to_vec(raw.as_slice(), CompressionLevel::Fastest);
        truncated_skip.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        truncated_skip.extend_from_slice(&10u32.to_le_bytes());
        truncated_skip.extend_from_slice(b"short");
        assert!(decode(&truncated_skip, MrsBehavior::Domain).is_err());

        // 5. Uncompressed trailing bytes after the MRS payload are rejected (Domain and IpCidr).
        let mut with_trailing = raw.clone();
        with_trailing.push(0x42);
        let trailing_uncompressed =
            compress_to_vec(with_trailing.as_slice(), CompressionLevel::Fastest);
        let trail_err = decode(&trailing_uncompressed, MrsBehavior::Domain).unwrap_err();
        assert!(
            trail_err.to_string().contains("trailing bytes"),
            "expected trailing bytes error, got {trail_err}"
        );
        let mut ip_set = IpCidrSet::new();
        ip_set.add_str("10.0.0.0/8");
        ip_set.merge();
        let mut ip_trailing = raw_mrs(1, &MrsPayload::IpCidr(ip_set));
        ip_trailing.push(0x99);
        let ip_trail_err = decode(
            &compress_to_vec(ip_trailing.as_slice(), CompressionLevel::Fastest),
            MrsBehavior::IpCidr,
        )
        .unwrap_err();
        assert!(
            ip_trail_err.to_string().contains("trailing bytes"),
            "{ip_trail_err}"
        );

        // 5b. Frame header reserved bit set is rejected.
        let mut reserved_bit = compress_to_vec(raw.as_slice(), CompressionLevel::Fastest);
        reserved_bit[4] |= 0x08;
        let res_err = decode(&reserved_bit, MrsBehavior::Domain).unwrap_err();
        assert!(res_err.to_string().contains("reserved bit"), "{res_err}");

        // 5c. Declared frame_content_size mismatch in a multi-frame stream is rejected.
        // Single-segment raw-block frame declaring size = 2 while actually containing 1 byte.
        let mut bad_fcs = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x02]; // Single_Segment=1, FCS=2
        bad_fcs.extend_from_slice(&[(1u8 << 3) | 1, 0x00, 0x00]); // last raw block, len=1
        bad_fcs.push(raw[0]);
        bad_fcs.extend_from_slice(&compress_to_vec(&raw[1..], CompressionLevel::Fastest));
        let fcs_err = decode(&bad_fcs, MrsBehavior::Domain).unwrap_err();
        assert!(
            fcs_err.to_string().contains("content size mismatch"),
            "{fcs_err}"
        );

        // 6. One cumulative output budget covers concatenated frames.
        let mut frame1 = Vec::new();
        frame1.extend_from_slice(&MAGIC);
        frame1.push(MrsBehavior::Domain.byte());
        frame1.extend_from_slice(&0i64.to_be_bytes());
        frame1.extend_from_slice(&0i64.to_be_bytes());
        frame1.resize(100 * 1024, 0);
        let frame2 = vec![0u8; 100 * 1024];
        let mut two_frames = compress_to_vec(frame1.as_slice(), CompressionLevel::Fastest);
        two_frames.extend_from_slice(&compress_to_vec(
            frame2.as_slice(),
            CompressionLevel::Fastest,
        ));
        let over_err = decode_bounded(&two_frames, MrsBehavior::Domain, 160 * 1024).unwrap_err();
        assert!(
            matches!(
                over_err,
                FormatError::Budget(BudgetExceeded { limit: 163_840, .. })
            ),
            "expected budget error, got {over_err}"
        );

        // 7. A later frame declaring more than the whole budget fails at its header.
        let mut declared_second = compress_to_vec(frame1.as_slice(), CompressionLevel::Fastest);
        declared_second.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x80, 0x00]);
        declared_second.extend_from_slice(&(200u32 * 1024).to_le_bytes());
        let decl2_err =
            decode_bounded(&declared_second, MrsBehavior::Domain, 160 * 1024).unwrap_err();
        assert!(
            matches!(
                decl2_err,
                FormatError::Budget(BudgetExceeded {
                    limit: 163_840,
                    attempted: 204_800,
                })
            ),
            "expected declared budget error, got {decl2_err}"
        );
    }
}
