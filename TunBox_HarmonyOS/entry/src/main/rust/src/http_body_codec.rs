//! RFC1951 (DEFLATE) + RFC1952 (gzip) + RFC1950 (zlib) memory codec (Phase 2).
//!
//! 1:1 port of `entry/src/main/ets/commons/subscription/HttpBodyCodec.ets`, preserving:
//! - Magic detection (`looks_compressed`): gzip `1f 8b` or zlib `0x78` with `(CMF<<8|FLG) % 31 == 0`.
//! - Pass-through on non-compressed payloads.
//! - Strict validation of gzip headers (FEXTRA LE XLEN, FNAME, FCOMMENT, FHCRC), CRC32, ISIZE.
//! - Strict validation of zlib headers (CM=8, CINFO<=7, FCHECK, reject FDICT), Adler-32.
//! - Hard 16 MiB decompression bomb cap.
//! - Exact descriptive error messages matching the ArkTS gate contract.

use std::sync::OnceLock;

pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    end: usize,
    bit_buf: u32,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], start: usize, end: usize) -> Self {
        Self {
            data,
            pos: start,
            end,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn bits(&mut self, need: u32) -> Result<u32, String> {
        let mut value = self.bit_buf;
        while self.bit_cnt < need {
            if self.pos >= self.end {
                return Err("inflate: 输入被截断（位流提前结束）".to_string());
            }
            value |= (self.data[self.pos] as u32) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
        self.bit_buf = value >> need;
        self.bit_cnt -= need;
        Ok(value & ((1u32 << need) - 1))
    }

    #[inline]
    fn align_to_byte(&mut self) {
        self.bit_buf = 0;
        self.bit_cnt = 0;
    }

    #[inline]
    fn read_aligned_byte(&mut self) -> Result<u8, String> {
        if self.bit_cnt != 0 {
            return Err("inflate: 内部错误（stored 块未按字节对齐）".to_string());
        }
        if self.pos >= self.end {
            return Err("inflate: 输入被截断（stored 块数据不足）".to_string());
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }
}

struct ByteSink {
    buf: Vec<u8>,
    limit: usize,
}

impl ByteSink {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(limit.min(4096)),
            limit,
        }
    }

    #[inline]
    fn size(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    fn ensure(&mut self, extra: usize) -> Result<(), String> {
        let need = self
            .buf
            .len()
            .checked_add(extra)
            .ok_or_else(|| self.overflow_err())?;
        if need > self.limit {
            return Err(self.overflow_err());
        }
        Ok(())
    }

    fn overflow_err(&self) -> String {
        let mib = (self.limit as f64) / (1024.0 * 1024.0);
        if mib.fract() == 0.0 {
            format!(
                "inflate: 解压后超过 {} MiB 上限（疑似压缩炸弹）",
                mib as u64
            )
        } else {
            format!("inflate: 解压后超过 {mib} MiB 上限（疑似压缩炸弹）")
        }
    }

    #[inline]
    fn push(&mut self, value: u8) -> Result<(), String> {
        self.ensure(1)?;
        self.buf.push(value);
        Ok(())
    }

    #[inline]
    fn copy_back(&mut self, distance: usize, count: usize) -> Result<(), String> {
        self.ensure(count)?;
        let start_len = self.buf.len();
        self.buf.reserve(count);
        if distance >= count {
            let src = start_len - distance;
            self.buf.extend_from_within(src..src + count);
        } else {
            for src in (start_len - distance..).take(count) {
                let b = self.buf[src];
                self.buf.push(b);
            }
        }
        Ok(())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

struct HuffmanTable {
    count: [i32; 16],
    symbol: Vec<u16>,
}

fn build_huffman(lengths: &[i32]) -> Result<HuffmanTable, String> {
    let size = lengths.len();
    let mut count = [0i32; 16];
    for &len in lengths {
        if !(0..=15).contains(&len) {
            return Err(format!("inflate: Huffman 码长非法（{len}）"));
        }
        count[len as usize] += 1;
    }
    let mut symbol = vec![0u16; size];
    if count[0] as usize == size {
        return Ok(HuffmanTable { count, symbol });
    }
    let mut left: i32 = 1;
    for &cnt in count.iter().skip(1) {
        left = (left << 1) - cnt;
        if left < 0 {
            return Err("inflate: Huffman 表过订阅（码长组合非法）".to_string());
        }
    }
    let single_code = count[1] == 1 && (count[0] as usize) == size - 1;
    if left > 0 && !single_code {
        return Err("inflate: Huffman 表不完整（码字覆盖不全）".to_string());
    }
    let mut offs = [0usize; 16];
    for len in 1..15 {
        offs[len + 1] = offs[len] + (count[len] as usize);
    }
    for (i, &len) in lengths.iter().enumerate() {
        if len != 0 {
            let l = len as usize;
            symbol[offs[l]] = i as u16;
            offs[l] += 1;
        }
    }
    Ok(HuffmanTable { count, symbol })
}

#[inline]
fn decode_symbol(reader: &mut BitReader<'_>, table: &HuffmanTable) -> Result<u16, String> {
    let mut code: i32 = 0;
    let mut first: i32 = 0;
    let mut index: i32 = 0;
    for len in 1..=15 {
        code |= reader.bits(1)? as i32;
        let count = table.count[len];
        if code - first < count {
            let sym_idx = (index + (code - first)) as usize;
            return Ok(table.symbol[sym_idx]);
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    Err("inflate: 非法 Huffman 编码（码字不在表内）".to_string())
}

fn inflate_raw(data: &[u8], start: usize, end: usize, limit: usize) -> Result<Vec<u8>, String> {
    let mut reader = BitReader::new(data, start, end);
    let mut sink = ByteSink::new(limit);
    loop {
        let final_block = reader.bits(1)?;
        let btype = reader.bits(2)?;
        match btype {
            0 => stored_block(&mut reader, &mut sink)?,
            1 => fixed_block(&mut reader, &mut sink)?,
            2 => dynamic_block(&mut reader, &mut sink)?,
            _ => return Err("inflate: 非法块类型 3（RFC1951 未定义）".to_string()),
        }
        if final_block != 0 {
            break;
        }
    }
    Ok(sink.into_bytes())
}

fn stored_block(reader: &mut BitReader<'_>, sink: &mut ByteSink) -> Result<(), String> {
    reader.align_to_byte();
    let len = (reader.read_aligned_byte()? as u16) | ((reader.read_aligned_byte()? as u16) << 8);
    let nlen = (reader.read_aligned_byte()? as u16) | ((reader.read_aligned_byte()? as u16) << 8);
    if (len ^ 0xffff) != nlen {
        return Err(format!(
            "inflate: stored 块 LEN/NLEN 校验失败（LEN={len}, NLEN={nlen}）"
        ));
    }
    sink.ensure(len as usize)?;
    for _ in 0..len {
        let b = reader.read_aligned_byte()?;
        sink.buf.push(b);
    }
    Ok(())
}

fn fixed_block(reader: &mut BitReader<'_>, sink: &mut ByteSink) -> Result<(), String> {
    static FIXED_TABLES: OnceLock<(HuffmanTable, HuffmanTable)> = OnceLock::new();
    let (lit_table, dist_table) = FIXED_TABLES.get_or_init(|| {
        let mut lit_lens = [0i32; 288];
        for v in &mut lit_lens[0..144] {
            *v = 8;
        }
        for v in &mut lit_lens[144..256] {
            *v = 9;
        }
        for v in &mut lit_lens[256..280] {
            *v = 7;
        }
        for v in &mut lit_lens[280..288] {
            *v = 8;
        }
        let dist_lens = [5i32; 32];
        // INFALLIBLE: RFC1951 §3.2.6 fixed Huffman tables are mathematically complete.
        let lt = build_huffman(&lit_lens).unwrap_or_else(|_| HuffmanTable {
            count: [0; 16],
            symbol: Vec::new(),
        });
        let dt = build_huffman(&dist_lens).unwrap_or_else(|_| HuffmanTable {
            count: [0; 16],
            symbol: Vec::new(),
        });
        (lt, dt)
    });
    decode_codes(reader, sink, lit_table, dist_table)
}

fn dynamic_block(reader: &mut BitReader<'_>, sink: &mut ByteSink) -> Result<(), String> {
    let hlit = (reader.bits(5)? + 257) as usize;
    let hdist = (reader.bits(5)? + 1) as usize;
    let hclen = (reader.bits(4)? + 4) as usize;
    if hlit > 286 {
        return Err(format!("inflate: HLIT 超出上限（{hlit} > 286）"));
    }
    if hdist > 30 {
        return Err(format!("inflate: HDIST 超出上限（{hdist} > 30）"));
    }
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_lens = [0i32; 19];
    for &idx in ORDER.iter().take(hclen) {
        cl_lens[idx] = reader.bits(3)? as i32;
    }
    let cl_table = build_huffman(&cl_lens)?;

    let total = hlit + hdist;
    let mut lengths = vec![0i32; total];
    let mut index = 0usize;
    while index < total {
        let sym = decode_symbol(reader, &cl_table)?;
        if sym < 16 {
            lengths[index] = sym as i32;
            index += 1;
        } else if sym == 16 {
            if index == 0 {
                return Err("inflate: 码长重复符号 16 前面没有可复制的码长".to_string());
            }
            let prev = lengths[index - 1];
            let repeat = (reader.bits(2)? + 3) as usize;
            if index + repeat > total {
                return Err("inflate: 码长重复次数越过数组末尾".to_string());
            }
            for _ in 0..repeat {
                lengths[index] = prev;
                index += 1;
            }
        } else if sym == 17 {
            let repeat = (reader.bits(3)? + 3) as usize;
            if index + repeat > total {
                return Err("inflate: 码长零填充次数越过数组末尾".to_string());
            }
            for _ in 0..repeat {
                lengths[index] = 0;
                index += 1;
            }
        } else if sym == 18 {
            let repeat = (reader.bits(7)? + 11) as usize;
            if index + repeat > total {
                return Err("inflate: 码长零填充次数越过数组末尾".to_string());
            }
            for _ in 0..repeat {
                lengths[index] = 0;
                index += 1;
            }
        } else {
            return Err(format!("inflate: 非法码长符号 {sym}"));
        }
    }
    if lengths[256] == 0 {
        return Err("inflate: 动态块缺少块结束符 256".to_string());
    }
    let lit_table = build_huffman(&lengths[0..hlit])?;
    let dist_table = build_huffman(&lengths[hlit..total])?;
    decode_codes(reader, sink, &lit_table, &dist_table)
}

fn decode_codes(
    reader: &mut BitReader<'_>,
    sink: &mut ByteSink,
    lit: &HuffmanTable,
    dist: &HuffmanTable,
) -> Result<(), String> {
    loop {
        let sym = decode_symbol(reader, lit)?;
        if sym < 256 {
            sink.push(sym as u8)?;
            continue;
        }
        if sym == 256 {
            return Ok(());
        }
        if !(257..=285).contains(&sym) {
            return Err(format!("inflate: 非法长度符号 {sym}（286/287 保留）"));
        }
        let len_index = (sym - 257) as usize;
        let length = (LEN_BASE[len_index] as usize) + (reader.bits(LEN_EXTRA[len_index] as u32)? as usize);
        let dist_sym = decode_symbol(reader, dist)?;
        if dist_sym >= 30 {
            return Err(format!("inflate: 非法距离符号 {dist_sym}（30/31 保留）"));
        }
        let distance =
            (DIST_BASE[dist_sym as usize] as usize) + (reader.bits(DIST_EXTRA[dist_sym as usize] as u32)? as usize);
        if distance > sink.size() {
            return Err(format!(
                "inflate: 回溯距离越界（{distance} > 已解压 {}）",
                sink.size()
            ));
        }
        sink.copy_back(distance, length)?;
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for n in 0..256u32 {
            let mut c = n;
            for _ in 0..8 {
                c = if (c & 1) != 0 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            t[n as usize] = c;
        }
        t
    });
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = (crc >> 8) ^ table[((crc ^ (b as u32)) & 0xff) as usize];
    }
    crc ^ 0xffff_ffffu32
}

pub fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        let end = (i + 5552).min(data.len());
        while i < end {
            a += data[i] as u32;
            b += a;
            i += 1;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

#[inline]
fn is_zlib_header(b0: u8, b1: u8) -> bool {
    b0 == 0x78 && (((b0 as u16) << 8) | (b1 as u16)).is_multiple_of(31)
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
fn read_u32_be(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub fn looks_compressed(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    if bytes[0] == 0x1f && bytes[1] == 0x8b {
        return true;
    }
    is_zlib_header(bytes[0], bytes[1])
}

pub fn decompress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    decompress_with_limit(bytes, MAX_OUTPUT_BYTES)
}

pub fn decompress_with_limit(bytes: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if !looks_compressed(bytes) {
        if bytes.len() > limit {
            return Err(format!(
                "响应体大小 {} 字节超过限制 {limit} 字节",
                bytes.len()
            ));
        }
        return Ok(bytes.to_vec());
    }
    if bytes[0] == 0x1f && bytes[1] == 0x8b {
        return inflate_gzip(bytes, limit);
    }
    inflate_zlib(bytes, limit)
}

fn skip_zero_terminated(bytes: &[u8], from: usize, label: &str) -> Result<usize, String> {
    let mut pos = from;
    while pos < bytes.len() && bytes[pos] != 0 {
        pos += 1;
    }
    if pos >= bytes.len() {
        return Err(format!("gzip: {label} 没有 0 结尾（头部被截断）"));
    }
    Ok(pos + 1)
}

fn inflate_gzip(bytes: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if bytes.len() < 18 {
        return Err("gzip: 数据过短（头部或尾部被截断）".to_string());
    }
    if bytes[0] != 0x1f || bytes[1] != 0x8b {
        return Err("gzip: 魔数不是 1f 8b".to_string());
    }
    if bytes[2] != 0x08 {
        return Err(format!("gzip: 压缩方法不是 deflate（CM={}）", bytes[2]));
    }
    let flags = bytes[3];
    if (flags & 0xe0) != 0 {
        return Err(format!("gzip: 头部保留位非 0（FLG=0x{flags:x}）"));
    }
    let mut pos = 10usize;
    if (flags & 0x04) != 0 {
        if pos + 2 > bytes.len() {
            return Err("gzip: FEXTRA 长度字段被截断".to_string());
        }
        let xlen = (bytes[pos] as usize) | ((bytes[pos + 1] as usize) << 8);
        pos += 2;
        if pos + xlen > bytes.len() {
            return Err(format!("gzip: FEXTRA 内容被截断（声明 {xlen} 字节）"));
        }
        pos += xlen;
    }
    if (flags & 0x08) != 0 {
        pos = skip_zero_terminated(bytes, pos, "FNAME")?;
    }
    if (flags & 0x10) != 0 {
        pos = skip_zero_terminated(bytes, pos, "FCOMMENT")?;
    }
    if (flags & 0x02) != 0 {
        if pos + 2 > bytes.len() {
            return Err("gzip: FHCRC 字段被截断".to_string());
        }
        pos += 2;
    }
    let body_end = bytes.len() - 8;
    if pos > body_end {
        return Err("gzip: 头部长度超过压缩数据范围".to_string());
    }
    let out = inflate_raw(bytes, pos, body_end, limit)?;
    let want_crc = read_u32_le(bytes, bytes.len() - 8);
    let want_size = read_u32_le(bytes, bytes.len() - 4);
    if want_size != (out.len() as u32) {
        return Err(format!(
            "gzip: ISIZE 与解压长度不一致（尾部 {want_size}，实际 {}）",
            out.len()
        ));
    }
    let actual_crc = crc32(&out);
    if actual_crc != want_crc {
        return Err("gzip: CRC32 校验失败（数据被截断或损坏）".to_string());
    }
    Ok(out)
}

fn inflate_zlib(bytes: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if bytes.len() < 8 {
        return Err("zlib: 数据过短（头部或 Adler-32 被截断）".to_string());
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    if (cmf & 0x0f) != 8 {
        return Err(format!("zlib: 压缩方法不是 deflate（CM={}）", cmf & 0x0f));
    }
    if (cmf >> 4) > 7 {
        return Err(format!("zlib: 窗口大小非法（CINFO={}）", cmf >> 4));
    }
    if !(((cmf as u16) << 8) | (flg as u16)).is_multiple_of(31) {
        return Err("zlib: CMF/FLG 校验失败（头部损坏）".to_string());
    }
    if (flg & 0x20) != 0 {
        return Err("zlib: 数据流声明了预置字典（FDICT），订阅正文不会用到，拒绝解压".to_string());
    }
    let body_end = bytes.len() - 4;
    let out = inflate_raw(bytes, 2, body_end, limit)?;
    let want = read_u32_be(bytes, bytes.len() - 4);
    let actual = adler32(&out);
    if actual != want {
        return Err("zlib: Adler-32 校验失败（数据被截断或损坏）".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_and_passthrough() {
        assert!(!looks_compressed(b""));
        assert!(!looks_compressed(b"a"));
        assert!(!looks_compressed(b"proxies:\n"));
        assert!(looks_compressed(&[0x1f, 0x8b]));
        assert!(looks_compressed(&[0x78, 0x9c]));
        assert!(looks_compressed(&[0x78, 0x01]));
        assert!(looks_compressed(&[0x78, 0xda]));
        assert!(!looks_compressed(&[0x78, 0x9d]));

        let plain = b"vless://example";
        assert_eq!(decompress(plain).expect("passthrough"), plain);
    }

    #[test]
    fn stored_gzip_and_zlib_roundtrip() {
        // Minimal valid gzip of "hello" using a stored deflate block
        let payload = b"hello";
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0];
        // BFINAL=1, BTYPE=00 -> 0x01, LEN=5, NLEN=!5
        gz.push(0x01);
        gz.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        gz.extend_from_slice(&(!(payload.len() as u16)).to_le_bytes());
        gz.extend_from_slice(payload);
        gz.extend_from_slice(&crc32(payload).to_le_bytes());
        gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        assert_eq!(decompress(&gz).expect("gzip stored"), payload);

        // Minimal valid zlib of "hello" using a stored deflate block
        let mut zl = vec![0x78, 0x01, 0x01];
        zl.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        zl.extend_from_slice(&(!(payload.len() as u16)).to_le_bytes());
        zl.extend_from_slice(payload);
        zl.extend_from_slice(&adler32(payload).to_be_bytes());
        assert_eq!(decompress(&zl).expect("zlib stored"), payload);

        // Corrupt CRC must fail
        let mut bad_gz = gz.clone();
        let last = bad_gz.len() - 5;
        bad_gz[last] ^= 0xff;
        assert!(decompress(&bad_gz).is_err());

        // FDICT must fail
        let bad_zl = vec![0x78, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(decompress(&bad_zl).is_err());
    }
}
