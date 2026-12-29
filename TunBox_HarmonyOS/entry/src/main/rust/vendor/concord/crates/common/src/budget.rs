//! Explicit `u64` byte budgets and strict bounded `Read` adapters.
//!
//! Unlike `std::io::Read::take`, [`BoundedReader`] distinguishes exact-size EOF from
//! overflow and returns [`BudgetExceeded`] once input exceeds the budget by one byte.

use std::fmt;
use std::io::{self, Read};

/// Default byte cap for remote/cached subscriptions, rule providers and module resources
/// when no explicit `size-limit` is configured (`.agents/reference-choices.md`).
pub const DEFAULT_RESOURCE_LIMIT: u64 = 64 * 1024 * 1024;

/// Default byte cap for Geo databases (`MMDB`, `ASN`, `GeoSite.dat`) on download, validation
/// and streaming reads (`.agents/reference-choices.md`).
pub const DEFAULT_GEO_LIMIT: u64 = 128 * 1024 * 1024;

/// Default uncompressed byte cap when decoding `.mrs` zstd streams without an explicit
/// `size-limit` (`.agents/reference-choices.md`).
pub const DEFAULT_MRS_INFLATE_LIMIT: u64 = 128 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetExceeded {
    pub limit: u64,
    pub attempted: u64,
}

impl BudgetExceeded {
    pub fn into_io(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }

    pub fn from_io(err: &io::Error) -> Option<Self> {
        err.get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
            .copied()
    }
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "length limit exceeded (limit {} bytes)", self.limit)
    }
}

impl std::error::Error for BudgetExceeded {}

/// Monotonic `u64` byte counter that never silently widens or overflows to unbounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteBudget {
    limit: u64,
    used: u64,
}

impl ByteBudget {
    pub const fn new(limit: u64) -> Self {
        ByteBudget { limit, used: 0 }
    }

    pub const fn used(&self) -> u64 {
        self.used
    }

    pub const fn limit(&self) -> u64 {
        self.limit
    }

    pub const fn remaining(&self) -> u64 {
        self.limit - self.used
    }

    pub const fn exceeded(&self, bytes: u64) -> BudgetExceeded {
        BudgetExceeded {
            limit: self.limit,
            attempted: self.used.saturating_add(bytes),
        }
    }

    pub fn check_write(&self, bytes: usize) -> Result<(), BudgetExceeded> {
        let want = u64::try_from(bytes).unwrap_or(u64::MAX);
        if want > self.remaining() {
            return Err(self.exceeded(want));
        }
        Ok(())
    }

    pub fn ensure_len(len: usize, limit: u64) -> Result<(), BudgetExceeded> {
        let mut budget = ByteBudget::new(limit);
        budget.charge_usize(len)
    }

    pub fn charge(&mut self, bytes: u64) -> Result<(), BudgetExceeded> {
        match self.used.checked_add(bytes) {
            Some(next) if next <= self.limit => {
                self.used = next;
                Ok(())
            }
            _ => Err(self.exceeded(bytes)),
        }
    }

    pub fn charge_usize(&mut self, bytes: usize) -> Result<(), BudgetExceeded> {
        self.charge(u64::try_from(bytes).unwrap_or(u64::MAX))
    }
}

/// Maximum byte length representable as a contiguous Rust slice or `Vec<u8>` on this target.
pub const fn max_slice_bytes() -> u64 {
    isize::MAX as u64
}

/// Checks that `bytes` fits within both `limit` and the target's contiguous slice capacity.
pub fn check_slice_len(bytes: u64, limit: u64) -> Result<usize, BudgetExceeded> {
    let cap = limit.min(max_slice_bytes());
    if bytes > cap {
        return Err(BudgetExceeded {
            limit: cap,
            attempted: bytes,
        });
    }
    usize::try_from(bytes).map_err(|_| BudgetExceeded {
        limit: cap,
        attempted: bytes,
    })
}

/// A [`Read`] adapter that fails with [`BudgetExceeded`] instead of silently truncating.
pub struct BoundedReader<R> {
    inner: R,
    budget: ByteBudget,
}

impl<R> BoundedReader<R> {
    pub const fn new(inner: R, limit: u64) -> Self {
        BoundedReader {
            inner,
            budget: ByteBudget::new(limit),
        }
    }

    pub const fn budget(&self) -> &ByteBudget {
        &self.budget
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.budget.remaining();
        if remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(self.budget.exceeded(1).into_io()),
            };
        }
        let cap = usize::try_from(remaining).map_or(buf.len(), |rem| buf.len().min(rem));
        let (target, _) = buf.split_at_mut(cap);
        let read = self.inner.read(target)?;
        self.budget
            .charge_usize(read)
            .map_err(BudgetExceeded::into_io)?;
        Ok(read)
    }
}

/// Streams `reader` through a fixed `buf_len`-byte buffer up to `limit` bytes, feeding each
/// chunk to `on_chunk` and failing with [`BudgetExceeded`] on `limit + 1`.
pub fn read_chunks_bounded<R: Read>(
    reader: R,
    limit: u64,
    buf_len: usize,
    mut on_chunk: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut bounded = BoundedReader::new(reader, limit);
    let mut piece = vec![0u8; buf_len.max(1)];
    loop {
        match bounded.read(&mut piece) {
            Ok(0) => return Ok(()),
            Ok(read) => on_chunk(piece.get(..read).unwrap_or_default()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

/// Reads an entire stream into a `Vec<u8>` of up to `limit` bytes, failing on `limit + 1`.
pub fn read_to_vec_bounded<R: Read>(reader: R, limit: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    BoundedReader::new(reader, limit).read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_budget_handles_u64_boundaries_without_overflow() {
        let mut budget = ByteBudget::new(u64::from(u32::MAX) + 10);
        budget.charge(u64::from(u32::MAX)).unwrap();
        assert_eq!(budget.remaining(), 10);
        budget.charge(10).unwrap();
        assert_eq!(budget.remaining(), 0);
        let err = budget.charge(1).unwrap_err();
        assert_eq!(err.limit, u64::from(u32::MAX) + 10);
        assert_eq!(err.attempted, u64::from(u32::MAX) + 11);
        assert_eq!(budget.used(), u64::from(u32::MAX) + 10);

        let mut max = ByteBudget::new(u64::MAX);
        max.charge(u64::MAX - 1).unwrap();
        let overflow = max.charge(2).unwrap_err();
        assert_eq!(overflow.limit, u64::MAX);
        assert_eq!(overflow.attempted, u64::MAX);
        assert_eq!(max.used(), u64::MAX - 1);
    }

    #[test]
    fn bounded_reader_accepts_exact_limit_and_rejects_one_byte_over() {
        let exact = read_to_vec_bounded(&b"abcd"[..], 4).unwrap();
        assert_eq!(exact, b"abcd");

        let empty = read_to_vec_bounded(&b""[..], 0).unwrap();
        assert!(empty.is_empty());

        let over = read_to_vec_bounded(&b"abcde"[..], 4).unwrap_err();
        let exceeded = BudgetExceeded::from_io(&over).expect("typed BudgetExceeded");
        assert_eq!(exceeded.limit, 4);
        assert!(over.to_string().contains("4"));

        let over_zero = read_to_vec_bounded(&b"x"[..], 0).unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&over_zero).unwrap().limit, 0);
    }

    #[test]
    fn read_chunks_bounded_streams_and_rejects_overflow() {
        let mut seen = Vec::new();
        read_chunks_bounded(&b"abcdef"[..], 6, 2, |c| seen.extend_from_slice(c)).unwrap();
        assert_eq!(seen.as_slice(), b"abcdef".as_slice());

        let err = read_chunks_bounded(&b"abcdefg"[..], 6, 2, |_| {}).unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&err).unwrap().limit, 6);
    }
}
