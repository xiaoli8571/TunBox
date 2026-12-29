//! Concatenated zstd frames read as one stream. Skippable frames are left out, and every other
//! frame is held to its header and, where it carries one, its content checksum.

use std::io::{self, ErrorKind, Read};

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use crate::budget::BudgetExceeded;

pub struct FrameReader<'a> {
    source: &'a [u8],
    decoder: FrameDecoder,
    declared_limit: u64,
    frame_declared: Option<u64>,
    frame_emitted: u64,
}

fn invalid_data(err: impl std::fmt::Display) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, err.to_string())
}

impl<'a> FrameReader<'a> {
    /// A frame whose window passes `window_limit`, or whose header declares more than
    /// `declared_limit`, fails with [`BudgetExceeded`]. The whole output is not limited here.
    pub fn new(source: &'a [u8], window_limit: u64, declared_limit: u64) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(decoder.max_window_size().min(window_limit));
        FrameReader {
            source,
            decoder,
            declared_limit,
            frame_declared: None,
            frame_emitted: 0,
        }
    }

    fn next_frame(&mut self) -> io::Result<bool> {
        while !self.source.is_empty() {
            let descriptor = match self.source {
                [0x28, 0xB5, 0x2F, 0xFD, descriptor, ..] => *descriptor,
                _ => 0,
            };
            // ruzstd accepts the reserved bit and does not say whether a size was declared.
            if descriptor & 0x08 != 0 {
                return Err(invalid_data("zstd frame reserved bit set"));
            }
            match self.decoder.reset(&mut self.source) {
                Ok(()) => {
                    let declares = descriptor >> 6 != 0 || descriptor & 0x20 != 0;
                    self.frame_declared = declares.then(|| self.decoder.content_size());
                    self.frame_emitted = 0;
                    let limit = self.declared_limit;
                    return match self.frame_declared.filter(|size| *size > limit) {
                        Some(attempted) => Err(BudgetExceeded { limit, attempted }.into_io()),
                        None => Ok(true),
                    };
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skip = usize::try_from(length).ok();
                    let rest = skip.and_then(|skip| self.source.get(skip..));
                    let eof = || io::Error::new(ErrorKind::UnexpectedEof, "truncated skip");
                    self.source = rest.ok_or_else(eof)?;
                }
                Err(FrameDecoderError::WindowSizeTooBig {
                    requested: attempted,
                    max: limit,
                }) => return Err(BudgetExceeded { limit, attempted }.into_io()),
                Err(other) => return Err(invalid_data(other)),
            }
        }
        Ok(false)
    }
}

impl Read for FrameReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.decoder.is_finished() && self.decoder.can_collect() == 0 {
                if self.frame_declared.is_some_and(|n| self.frame_emitted != n) {
                    return Err(invalid_data("zstd frame content size mismatch"));
                }
                if let Some(sum) = self.decoder.get_checksum_from_data()
                    && self.decoder.get_calculated_checksum() != Some(sum)
                {
                    return Err(invalid_data("zstd content checksum mismatch"));
                }
                if !self.next_frame()? {
                    return Ok(0);
                }
            }
            while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(invalid_data)?;
            }
            if self.decoder.can_collect() > 0 {
                let n = self.decoder.read(buf)?;
                self.frame_emitted = self.frame_emitted.saturating_add(n as u64);
                return Ok(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;
    use crate::budget::read_to_vec_bounded;

    fn frame(content: &[u8]) -> Vec<u8> {
        compress_to_vec(content, CompressionLevel::Fastest)
    }

    fn read_four(parts: &[&[u8]]) -> io::Result<Vec<u8>> {
        let source = parts.concat();
        read_to_vec_bounded(FrameReader::new(&source, u64::MAX, u64::MAX), 4)
    }

    #[test]
    fn output_that_fills_the_limit_is_returned_once_the_rest_has_been_checked() {
        let full = frame(b"abcd");
        let empty = frame(b"");
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, 9];
        assert_eq!(read_four(&[&full]).unwrap(), b"abcd");
        assert_eq!(read_four(&[&frame(b"ab"), &frame(b"cd")]).unwrap(), b"abcd");
        assert_eq!(read_four(&[&full, &empty, &skippable]).unwrap(), b"abcd");

        let mut bad_sum = full.clone();
        *bad_sum.last_mut().unwrap() ^= 0xff;
        let mut bad_later_sum = empty.clone();
        *bad_later_sum.last_mut().unwrap() ^= 0xff;
        let mut reserved = empty.clone();
        reserved[4] |= 0x08;
        let wrong_size = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 1, 1, 0, 0];
        let cut = &empty[..empty.len() - 1];
        let cut_skip = &skippable[..skippable.len() - 1];
        let refused: [&[&[u8]]; 7] = [
            &[&bad_sum],
            &[&full, &bad_later_sum],
            &[&full, &reserved],
            &[&full, &wrong_size],
            &[&full, cut],
            &[&full, cut_skip],
            &[&full, &[0]],
        ];
        for parts in refused {
            let error = read_four(parts).unwrap_err();
            assert!(BudgetExceeded::from_io(&error).is_none(), "{error}");
        }
    }

    #[test]
    fn output_past_the_limit_is_found_by_probing_for_one_more_byte() {
        let over = BudgetExceeded {
            limit: 4,
            attempted: 5,
        };
        for parts in [
            &[frame(b"abcde").as_slice()][..],
            &[&frame(b"abcd"), &frame(b"e")],
            &[&frame(b"abcd"), &frame(b""), &frame(b"e")],
        ] {
            let error = read_four(parts).unwrap_err();
            assert_eq!(BudgetExceeded::from_io(&error), Some(over), "{parts:?}");
        }
    }
}
