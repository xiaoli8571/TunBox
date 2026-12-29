use concord_common::fuzzing::{Input, cuts, pieces};

use super::super::hpack::{Decoder, huffman_decode};
use super::super::hpack_tables::{HUFFMAN_CODES, HUFFMAN_LENS};

/// Dynamic table sizes to start from: none, small enough to evict on every insert, and the
/// 4096-byte default of RFC 7541 section 4.2 the HTTP/2 sniffer uses.
const TABLE_SIZES: [usize; 3] = [0, 64, 4096];

/// Reads a table size, a count of cut marks and the marks, then takes the rest as a header
/// block. Fed whole or in the pieces the cuts make, the decoder must emit the same fields,
/// fail at the same point and wait for the same number of bytes, its dynamic table never over
/// its size. Read as a Huffman string (RFC 7541 section 5.2), the rest must decode only to what
/// encodes back to it, and what it encodes to must decode back.
pub fn hpack_decode(data: &[u8]) {
    run(data);
}

/// How many fields the block decodes to whole.
pub(super) fn run(data: &[u8]) -> usize {
    let mut input = Input::new(data);
    let max = TABLE_SIZES
        .get(usize::from(input.u8()) % TABLE_SIZES.len())
        .copied()
        .unwrap_or_default();
    let marks = input.marks();
    let block = input.rest();
    let cuts = cuts(&marks, block.len());

    let whole = decode(max, &[block]);
    let in_pieces = decode(max, &pieces(block, &cuts));
    assert_eq!(
        in_pieces, whole,
        "the header block decoded differently cut at {cuts:?}"
    );

    if let Ok(decoded) = huffman_decode(block) {
        assert_eq!(huffman_encode(&decoded), block, "decoded {decoded:?}");
    }
    let encoded = huffman_encode(block);
    assert_eq!(huffman_decode(&encoded).ok().as_deref(), Some(block));
    whole.fields.len()
}

#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    failed: bool,
    needed_more: usize,
}

fn decode(max: usize, pieces: &[&[u8]]) -> Decoded {
    let mut decoder = Decoder::new(max);
    let mut fields = Vec::new();
    let mut failed = false;
    for piece in pieces {
        let result = decoder.write(piece, |name, value| {
            fields.push((name.to_vec(), value.to_vec()));
        });
        assert!(
            decoder.dynamic_size() <= max,
            "the dynamic table holds {} bytes over its {max}",
            decoder.dynamic_size()
        );
        if result.is_err() {
            failed = true;
            break;
        }
    }
    Decoded {
        fields,
        failed,
        needed_more: if failed { 0 } else { decoder.needed_more() },
    }
}

/// The code of RFC 7541 appendix B, padded with the high bits of EOS (all ones).
fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bits = 0u64;
    let mut held = 0u32;
    for &byte in input {
        let index = usize::from(byte);
        let code = HUFFMAN_CODES.get(index).copied().unwrap_or_default();
        let len = u32::from(HUFFMAN_LENS.get(index).copied().unwrap_or_default());
        bits = bits << len | u64::from(code);
        held += len;
        while held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    if held > 0 {
        let pad = 8 - held;
        out.push((bits << pad | ((1 << pad) - 1)) as u8);
    }
    out
}
