//! What the libFuzzer targets in `fuzz/` drive: byte strings read as sequences of segments,
//! fragments, clock steps and application calls, with the invariants every step keeps.

mod frag;
#[cfg(test)]
mod seeds;
mod tcp;

pub use frag::reassembly;
pub use tcp::segments;

/// Clock steps in microseconds, one per decade from a millisecond to past the keepalive idle
/// time, so a few steps reach every timer the stack and the reassembler keep.
const STEPS: [u64; 8] = [
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
];

/// The fuzzer's bytes read as fixed-width fields; zero once they run out.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn u8(&mut self) -> u8 {
        let Some((&byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        byte
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        head
    }
}

fn pick<T: Copy + Default, const N: usize>(table: &[T; N], index: impl Into<usize>) -> T {
    table.get(index.into() % N).copied().unwrap_or_default()
}
