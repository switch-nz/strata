//! Decompression codecs and block checksums, ported from the pure-Python
//! modules that remain the correctness reference and the fallback:
//!
//! | here                 | pure Python                          |
//! |----------------------|--------------------------------------|
//! | `lznt1`              | `engine/fs/lznt1.py`  `decompress`   |
//! | `lzxpress`           | `engine/lzxpress.py`  `decompress`   |
//! | `lzvn`               | `engine/decmpfs.py`   `lzvn_decode`  |
//! | `lzfse`              | `engine/lzfse.py`     `decode`       |
//! | `snappy`             | `engine/snappy.py`    `snappy_decompress` |
//! | `lz4_block`          | `engine/snappy.py`    `lz4_block_decompress` |
//! | `crc32c`             | `engine/vhdx.py`      `crc32c`       |
//! | `fletcher64`         | `engine/fs/apfs.py`   `fletcher64`   |
//!
//! Contract with `engine/native.py`: on success the output is byte for byte
//! what the Python function returns. A stream the Python function refuses is
//! refused here too (`STRATA_ERR_DATA`); the Python wrapper then runs the
//! pure-Python decoder on the same input, so the exception an examiner sees
//! (type and wording) is always the pure-Python one. That makes "fails
//! where Python fails" the only error property this code has to get right;
//! the order in which checks fire does not matter. tests/test_native_codecs.py
//! checks both properties on seeded random and damaged streams.
//!
//! No indexing here may panic (`panic = "abort"` would take the examiner's
//! whole session down): every read is bounds-checked first, and output grows
//! through `try_reserve` so a hostile size is an error, not an abort.

pub const STRATA_ERR_DATA: i32 = 5;

use crate::{STRATA_ERR_OOM, STRATA_ERR_PARAMS, STRATA_OK};

type R<T> = Result<T, i32>;

const BAD: i32 = STRATA_ERR_DATA;

#[inline]
fn reserve(out: &mut Vec<u8>, extra: usize) -> R<()> {
    if out.capacity() - out.len() < extra {
        out.try_reserve(extra).map_err(|_| STRATA_ERR_OOM)?;
    }
    Ok(())
}

#[inline]
fn push(out: &mut Vec<u8>, b: u8) -> R<()> {
    reserve(out, 1)?;
    out.push(b);
    Ok(())
}

#[inline]
fn extend(out: &mut Vec<u8>, s: &[u8]) -> R<()> {
    reserve(out, s.len())?;
    out.extend_from_slice(s);
    Ok(())
}

/// Append `length` bytes copied from `offset` back (1 <= offset <=
/// out.len(), checked by the caller). An overlapping copy repeats the
/// pattern, as byte-by-byte copying does.
#[inline]
fn copy_match(out: &mut Vec<u8>, offset: usize, length: usize) -> R<()> {
    reserve(out, length)?;
    let start = out.len() - offset;
    // Everything from `start` on repeats with period `offset`, so copying
    // the whole of it at once (doubling each time) is the same as copying
    // byte by byte.
    let mut remaining = length;
    while remaining > 0 {
        let take = (out.len() - start).min(remaining);
        out.extend_from_within(start..start + take);
        remaining -= take;
    }
    Ok(())
}

// -- LZNT1 (NTFS compression) -------------------------------------------------

/// Mirrors `decompress_chunk`: a bad token ends the chunk with what it has
/// (no error). `stop` is the total output length past which nothing is kept
/// (the caller's expected size), so decoding may stop there.
fn lznt1_chunk(body: &[u8], out: &mut Vec<u8>, stop: usize) -> R<()> {
    let base = out.len();
    let n = body.len();
    let mut i = 0usize;
    while i < n {
        let flags = body[i];
        i += 1;
        for bit in 0..8 {
            if i >= n {
                break;
            }
            if out.len() >= stop {
                return Ok(());
            }
            if (flags >> bit) & 1 == 0 {
                push(out, body[i])?;
                i += 1;
                continue;
            }
            if i + 1 >= n {
                return Ok(());
            }
            let token = body[i] as u32 | (body[i + 1] as u32) << 8;
            i += 2;
            let pos = out.len() - base;
            let mut length_mask: u32 = 0xFFF;
            let mut offset_shift: u32 = 12;
            let mut p = pos as i64 - 1;
            while p >= 0x10 {
                p >>= 1;
                length_mask >>= 1;
                offset_shift -= 1;
            }
            let length = (token & length_mask) as usize + 3;
            let offset = (token >> offset_shift) as usize + 1;
            if offset > pos {
                return Ok(());
            }
            copy_match(out, offset, length)?;
        }
    }
    Ok(())
}

pub fn lznt1(data: &[u8], expected: Option<usize>) -> R<Vec<u8>> {
    let mut out = Vec::new();
    let stop = expected.unwrap_or(usize::MAX);
    let n = data.len();
    let mut i = 0usize;
    while i + 2 <= n {
        let header = data[i] as usize | (data[i + 1] as usize) << 8;
        i += 2;
        if header == 0 {
            break;
        }
        let size = (header & 0x0FFF) + 1;
        let compressed = header & 0x8000 != 0;
        if i + size > n {
            break;
        }
        let body = &data[i..i + size];
        i += size;
        if compressed {
            lznt1_chunk(body, &mut out, stop)?;
        } else {
            extend(&mut out, body)?;
        }
        if out.len() >= stop {
            break;
        }
    }
    if let Some(e) = expected {
        if out.len() < e {
            let short = e - out.len();
            reserve(&mut out, short)?;
            out.resize(e, 0);
        }
        out.truncate(e);
    }
    Ok(out)
}

// -- LZXpress Huffman (prefetch) ----------------------------------------------

const XP_CHUNK: usize = 65536;
const XP_TABLE_BITS: u32 = 15;

fn u16_at(d: &[u8], i: usize) -> R<u32> {
    if i + 2 > d.len() {
        return Err(BAD);
    }
    Ok(d[i] as u32 | (d[i + 1] as u32) << 8)
}

struct XpBits<'a> {
    d: &'a [u8],
    i: usize,
    buf: u32,
    n: i32,
}

impl<'a> XpBits<'a> {
    fn new(d: &'a [u8], pos: usize) -> R<Self> {
        let buf = (u16_at(d, pos)? << 16) | u16_at(d, pos + 2)?;
        Ok(XpBits { d, i: pos + 4, buf, n: 32 })
    }
    #[inline]
    fn peek15(&self) -> usize {
        ((self.buf >> 17) & 0x7FFF) as usize
    }
    #[inline]
    fn skip(&mut self, k: u32) -> R<()> {
        self.buf = self.buf.wrapping_shl(k);
        self.n -= k as i32;
        if self.n < 16 {
            self.buf |= u16_at(self.d, self.i)? << (16 - self.n) as u32;
            self.i += 2;
            self.n += 16;
        }
        Ok(())
    }
    #[inline]
    fn take(&mut self, k: u32) -> R<u32> {
        if k == 0 {
            return Ok(0);
        }
        let v = (self.buf >> (32 - k)) & ((1u32 << k) - 1);
        self.skip(k)?;
        Ok(v)
    }
    fn byte(&mut self) -> R<u32> {
        if self.i >= self.d.len() {
            return Err(BAD);
        }
        let b = self.d[self.i] as u32;
        self.i += 1;
        Ok(b)
    }
    fn word(&mut self) -> R<u32> {
        let v = u16_at(self.d, self.i)?;
        self.i += 2;
        Ok(v)
    }
    fn dword(&mut self) -> R<u32> {
        let lo = self.word()?;
        Ok(lo | (self.word()? << 16))
    }
}

fn xp_table(data: &[u8], pos: usize, table: &mut [u16]) -> R<()> {
    if pos + 256 > data.len() {
        return Err(BAD);
    }
    let mut lengths = [0u8; 512];
    for i in 0..256 {
        let b = data[pos + i];
        lengths[2 * i] = b & 15;
        lengths[2 * i + 1] = b >> 4;
    }
    for t in table.iter_mut() {
        *t = 0;
    }
    let mut code: u64 = 0;
    for bitlen in 1..=XP_TABLE_BITS {
        let span = 1u64 << (XP_TABLE_BITS - bitlen);
        for (sym, &l) in lengths.iter().enumerate() {
            if l as u32 != bitlen {
                continue;
            }
            let base = code << (XP_TABLE_BITS - bitlen);
            if base + span > table.len() as u64 {
                return Err(BAD);
            }
            let v = sym as u16 | (bitlen as u16) << 9;
            for t in &mut table[base as usize..(base + span) as usize] {
                *t = v;
            }
            code += 1;
        }
        code <<= 1;
    }
    Ok(())
}

pub fn lzxpress(data: &[u8], expected: usize) -> R<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    if expected == 0 {
        return Ok(out);
    }
    let mut table = vec![0u16; 1 << XP_TABLE_BITS];
    let mut pos = 0usize;
    while out.len() < expected {
        xp_table(data, pos, &mut table)?;
        let mut bits = XpBits::new(data, pos + 256)?;
        let stop = expected.min(out.len() + XP_CHUNK);
        while out.len() < stop {
            let packed = table[bits.peek15()];
            let code_len = (packed >> 9) as u32;
            if code_len == 0 {
                return Err(BAD);
            }
            bits.skip(code_len)?;
            let mut sym = (packed & 0x1FF) as u32;
            if sym < 256 {
                push(&mut out, sym as u8)?;
                continue;
            }
            sym -= 256;
            let mut length = (sym & 15) as u64;
            let offbits = sym >> 4;
            if length == 15 {
                let extra = bits.byte()? as u64;
                if extra == 255 {
                    length = bits.word()? as u64;
                    if length == 0 {
                        length = bits.dword()? as u64;
                    }
                } else {
                    length = extra + 15;
                }
            }
            length += 3;
            let offset = (1usize << offbits) + bits.take(offbits)? as usize;
            if offset > out.len() {
                return Err(BAD);
            }
            // Python copies all `length` bytes, then trims to `expected`;
            // nothing after a copy that reaches `expected` is read (both
            // loops end), so copying only what is kept is the same result
            // without the (up to 4 GiB) overshoot.
            let keep = (expected - out.len()) as u64;
            copy_match(&mut out, offset, length.min(keep) as usize)?;
        }
        pos = bits.i;
    }
    out.truncate(expected);
    Ok(out)
}

// -- LZVN (decmpfs types 7/8, LZFSE "bvxn" blocks) ----------------------------

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Eos,
    Nop,
    Udef,
    SmlD,
    MedD,
    LrgD,
    PreD,
    SmlM,
    LrgM,
    SmlL,
    LrgL,
}

fn classify(op: u8) -> Op {
    match op {
        0x06 => Op::Eos,
        0x0E | 0x16 => Op::Nop,
        0x1E | 0x26 | 0x2E | 0x36 | 0x3E | 0x70..=0x7F | 0xD0..=0xDF => Op::Udef,
        0xA0..=0xBF => Op::MedD,
        0xE0 => Op::LrgL,
        0xE1..=0xEF => Op::SmlL,
        0xF0 => Op::LrgM,
        0xF1..=0xFF => Op::SmlM,
        _ if op & 7 == 7 => Op::LrgD,
        _ if op & 7 == 6 => Op::PreD,
        _ => Op::SmlD,
    }
}

pub fn lzvn(src: &[u8], out_size: usize) -> R<Vec<u8>> {
    let mut out = Vec::new();
    reserve(&mut out, out_size.min(1 << 20))?;
    let n = src.len();
    let mut i = 0usize;
    let mut dist = 0usize;
    while out.len() < out_size {
        if i >= n {
            return Err(BAD);
        }
        let op = src[i];
        let (mut lit, mut mat) = (0usize, 0usize);
        match classify(op) {
            Op::Eos => break,
            Op::Nop => {
                i += 1;
                continue;
            }
            Op::Udef => return Err(BAD),
            Op::SmlD => {
                if i + 2 > n {
                    return Err(BAD);
                }
                lit = (op >> 6) as usize;
                mat = ((op >> 3) & 7) as usize + 3;
                dist = ((op as usize & 7) << 8) | src[i + 1] as usize;
                i += 2;
            }
            Op::MedD => {
                if i + 3 > n {
                    return Err(BAD);
                }
                lit = ((op >> 3) & 3) as usize;
                let low = src[i + 1] as usize | (src[i + 2] as usize) << 8;
                mat = (((op as usize & 7) << 2) | (low & 3)) + 3;
                dist = low >> 2;
                i += 3;
            }
            Op::LrgD => {
                if i + 3 > n {
                    return Err(BAD);
                }
                lit = (op >> 6) as usize;
                mat = ((op >> 3) & 7) as usize + 3;
                dist = src[i + 1] as usize | (src[i + 2] as usize) << 8;
                i += 3;
            }
            Op::PreD => {
                lit = (op >> 6) as usize;
                mat = ((op >> 3) & 7) as usize + 3;
                i += 1;
            }
            Op::SmlM => {
                mat = (op & 0xF) as usize;
                i += 1;
            }
            Op::LrgM => {
                if i + 2 > n {
                    return Err(BAD);
                }
                mat = src[i + 1] as usize + 16;
                i += 2;
            }
            Op::SmlL => {
                lit = (op & 0xF) as usize;
                i += 1;
            }
            Op::LrgL => {
                if i + 2 > n {
                    return Err(BAD);
                }
                lit = src[i + 1] as usize + 16;
                i += 2;
            }
        }
        if lit > 0 {
            if i + lit > n {
                return Err(BAD);
            }
            extend(&mut out, &src[i..i + lit])?;
            i += lit;
        }
        if mat > 0 {
            if dist == 0 || dist > out.len() {
                return Err(BAD);
            }
            copy_match(&mut out, dist, mat)?;
        }
    }
    out.truncate(out_size);
    Ok(out)
}

// -- LZFSE ----------------------------------------------------------------------

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LIT_SYMBOLS: usize = 256;
const N_FREQ: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS;
const L_STATES: u32 = 64;
const M_STATES: u32 = 64;
const D_STATES: u32 = 256;
const LIT_STATES: u32 = 1024;
const MATCHES_PER_BLOCK: u32 = 10000;
const LITERALS_PER_BLOCK: u32 = 4 * MATCHES_PER_BLOCK;
const V1_HEADER: usize = 770;
const V2_FIXED: usize = 32;

const L_EXTRA: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE: [u32; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60];
const M_EXTRA: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE: [u32; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312];
const D_EXTRA: [u8; 64] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7,
    7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14,
    14, 14, 14, 15, 15, 15, 15,
];
const D_BASE: [u32; 64] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

const FREQ_BITS: [u8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2,
    14,
];
const FREQ_VALUE: [i8; 32] = [
    0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3,
    1, -1,
];

struct Hdr {
    n_raw: u64,
    n_literals: u64,
    n_literal_payload: u64,
    n_matches: u64,
    literal_bits: i64,
    literal_state: [u64; 4],
    n_lmd_payload: u64,
    lmd_bits: i64,
    l_state: u64,
    m_state: u64,
    d_state: u64,
    freq: [u32; N_FREQ],
}

fn rd_u16(d: &[u8], at: usize) -> u64 {
    u16::from_le_bytes([d[at], d[at + 1]]) as u64
}
fn rd_u32(d: &[u8], at: usize) -> u64 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]) as u64
}
fn rd_i32(d: &[u8], at: usize) -> i64 {
    i32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]) as i64
}
fn rd_u64(d: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[at..at + 8]);
    u64::from_le_bytes(b)
}

fn unpack_v2(d: &[u8], at: usize) -> R<(Hdr, usize)> {
    if at + V2_FIXED > d.len() {
        return Err(BAD);
    }
    let n_raw = rd_u32(d, at + 4);
    let v0 = rd_u64(d, at + 8);
    let v1 = rd_u64(d, at + 16);
    let v2 = rd_u64(d, at + 24);
    let size = (v2 & 0xFFFF_FFFF) as usize;
    if size < V2_FIXED || at + size > d.len() {
        return Err(BAD);
    }
    let mut h = Hdr {
        n_raw,
        n_literals: v0 & 0xFFFFF,
        n_literal_payload: (v0 >> 20) & 0xFFFFF,
        n_matches: (v0 >> 40) & 0xFFFFF,
        literal_bits: ((v0 >> 60) & 7) as i64 - 7,
        literal_state: [v1 & 0x3FF, (v1 >> 10) & 0x3FF, (v1 >> 20) & 0x3FF, (v1 >> 30) & 0x3FF],
        n_lmd_payload: (v1 >> 40) & 0xFFFFF,
        lmd_bits: ((v1 >> 60) & 7) as i64 - 7,
        l_state: (v2 >> 32) & 0x3FF,
        m_state: (v2 >> 42) & 0x3FF,
        d_state: (v2 >> 52) & 0x3FF,
        freq: [0; N_FREQ],
    };
    let (mut src, end) = (at + V2_FIXED, at + size);
    if src != end {
        let mut accum: u64 = 0;
        let mut nbits_in: u32 = 0;
        for i in 0..N_FREQ {
            while src < end && nbits_in + 8 <= 32 {
                accum |= (d[src] as u64) << nbits_in;
                nbits_in += 8;
                src += 1;
            }
            let low = (accum & 31) as usize;
            let used = FREQ_BITS[low] as u32;
            let value = match used {
                8 => 8 + ((accum >> 4) & 0xF) as u32,
                14 => 24 + ((accum >> 4) & 0x3FF) as u32,
                _ => FREQ_VALUE[low] as u32,
            };
            if used > nbits_in {
                return Err(BAD);
            }
            h.freq[i] = value;
            accum >>= used;
            nbits_in -= used;
        }
        if nbits_in >= 8 || src != end {
            return Err(BAD);
        }
    }
    Ok((h, size))
}

fn unpack_v1(d: &[u8], at: usize) -> R<(Hdr, usize)> {
    if at + V1_HEADER > d.len() {
        return Err(BAD);
    }
    let mut h = Hdr {
        n_raw: rd_u32(d, at + 4),
        n_literals: rd_u32(d, at + 12),
        n_matches: rd_u32(d, at + 16),
        n_literal_payload: rd_u32(d, at + 20),
        n_lmd_payload: rd_u32(d, at + 24),
        literal_bits: rd_i32(d, at + 28),
        literal_state: [
            rd_u16(d, at + 32),
            rd_u16(d, at + 34),
            rd_u16(d, at + 36),
            rd_u16(d, at + 38),
        ],
        lmd_bits: rd_i32(d, at + 40),
        l_state: rd_u16(d, at + 44),
        m_state: rd_u16(d, at + 46),
        d_state: rd_u16(d, at + 48),
        freq: [0; N_FREQ],
    };
    for i in 0..N_FREQ {
        h.freq[i] = rd_u16(d, at + 50 + 2 * i) as u32;
    }
    Ok((h, V1_HEADER))
}

fn check_header(h: &Hdr) -> R<()> {
    if h.n_literals > LITERALS_PER_BLOCK as u64 || h.n_matches > MATCHES_PER_BLOCK as u64 {
        return Err(BAD);
    }
    if h.literal_state.iter().any(|&s| s >= LIT_STATES as u64)
        || h.l_state >= L_STATES as u64
        || h.m_state >= M_STATES as u64
        || h.d_state >= D_STATES as u64
    {
        return Err(BAD);
    }
    let a = L_SYMBOLS;
    let b = a + M_SYMBOLS;
    let c = b + D_SYMBOLS;
    for (range, states) in [(0..a, L_STATES), (a..b, M_STATES), (b..c, D_STATES), (c..N_FREQ, LIT_STATES)] {
        let sum: u64 = h.freq[range].iter().map(|&f| f as u64).sum();
        if sum > states as u64 {
            return Err(BAD);
        }
    }
    if h.n_literals % 4 != 0 {
        return Err(BAD);
    }
    Ok(())
}

fn bit_length(x: u32) -> i32 {
    32 - x.leading_zeros() as i32
}

/// (bits to read, symbol, delta) per state; mirrors `_decoder_table`.
/// Frequencies were checked (sum <= nstates) by `check_header`.
fn decoder_table(nstates: u32, freq: &[u32]) -> Vec<(u32, u8, i64)> {
    let n_clz = 32 - bit_length(nstates);
    let mut t = Vec::with_capacity(nstates as usize);
    for (sym, &f) in freq.iter().enumerate() {
        if f == 0 {
            continue;
        }
        let k = (32 - bit_length(f)) - n_clz;
        let j0 = ((2 * nstates as i64) >> k) - f as i64;
        for j in 0..f as i64 {
            if j < j0 {
                t.push((k as u32, sym as u8, ((f as i64 + j) << k) - nstates as i64));
            } else {
                t.push(((k - 1) as u32, sym as u8, (j - j0) << (k - 1)));
            }
        }
    }
    t.resize(nstates as usize, (0, 0, 0));
    t
}

/// (total bits, value bits, delta, base) per state; mirrors `_value_table`.
fn value_table(nstates: u32, freq: &[u32], vbits: &[u8], vbase: &[u32]) -> Vec<(u32, u32, i64, u64)> {
    let n_clz = 32 - bit_length(nstates);
    let mut t = Vec::with_capacity(nstates as usize);
    for (sym, &f) in freq.iter().enumerate() {
        if f == 0 {
            continue;
        }
        let k = (32 - bit_length(f)) - n_clz;
        let j0 = ((2 * nstates as i64) >> k) - f as i64;
        let vb = vbits[sym] as u32;
        let base = vbase[sym] as u64;
        for j in 0..f as i64 {
            if j < j0 {
                t.push((k as u32 + vb, vb, ((f as i64 + j) << k) - nstates as i64, base));
            } else {
                t.push(((k - 1) as u32 + vb, vb, (j - j0) << (k - 1), base));
            }
        }
    }
    t.resize(nstates as usize, (0, 0, 0, 0));
    t
}

/// Bits taken from the end of data[start:end], going backwards.
struct FseReader<'a> {
    d: &'a [u8],
    pos: usize,
    start: usize,
    accum: u64,
    nbits: i64,
}

fn le_bytes(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for (k, &b) in s.iter().enumerate() {
        v |= (b as u64) << (8 * k);
    }
    v
}

impl<'a> FseReader<'a> {
    fn new(d: &'a [u8], end: usize, start: usize, bits: i64) -> R<Self> {
        if end > d.len() {
            return Err(BAD);
        }
        let mut pos = end;
        let (accum, nbits);
        if bits != 0 {
            if pos < start + 4 {
                return Err(BAD);
            }
            pos -= 4;
            accum = le_bytes(&d[pos..pos + 4]);
            nbits = bits + 32;
        } else {
            if pos < start + 3 {
                return Err(BAD);
            }
            pos -= 3;
            accum = le_bytes(&d[pos..pos + 3]);
            nbits = 24;
        }
        if !(24..32).contains(&nbits) || accum >> nbits != 0 {
            return Err(BAD);
        }
        Ok(FseReader { d, pos, start, accum, nbits })
    }

    #[inline]
    fn flush(&mut self) -> R<()> {
        let take = (63 - self.nbits) & !7;
        if take <= 0 {
            return Ok(());
        }
        let nbytes = (take >> 3) as usize;
        if self.pos < self.start + nbytes {
            return Err(BAD);
        }
        let pos = self.pos - nbytes;
        self.pos = pos;
        let incoming = le_bytes(&self.d[pos..pos + nbytes]);
        self.accum = (self.accum << take) | incoming;
        self.nbits += take;
        Ok(())
    }

    #[inline]
    fn pull(&mut self, n: u32) -> R<u64> {
        // Python would fail on a negative shift here; it cannot happen with
        // the table limits (at most 54 bits between flushes, 56 available)
        // but a refusal keeps it from being a panic if it ever did.
        if n as i64 > self.nbits {
            return Err(BAD);
        }
        self.nbits -= n as i64;
        let value = self.accum >> self.nbits;
        self.accum &= (1u64 << self.nbits) - 1;
        Ok(value)
    }
}

fn fse_literals(d: &[u8], at: usize, h: &Hdr) -> R<Vec<u8>> {
    let c = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS;
    let table = decoder_table(LIT_STATES, &h.freq[c..]);
    let end = at as u64 + h.n_literal_payload;
    if end > d.len() as u64 {
        return Err(BAD);
    }
    let mut rd = FseReader::new(d, end as usize, 0, h.literal_bits)?;
    let mut states = h.literal_state;
    let n = h.n_literals as usize;
    let mut out = vec![0u8; n];
    let mut i = 0;
    while i < n {
        rd.flush()?;
        for j in 0..4 {
            let (k, sym, delta) = table[states[j] as usize];
            let s = delta + rd.pull(k)? as i64;
            if s < 0 || s >= LIT_STATES as i64 {
                return Err(BAD);
            }
            states[j] = s as u64;
            out[i + j] = sym;
        }
        i += 4;
    }
    Ok(out)
}

fn fse_block(d: &[u8], at: usize, h: &Hdr, header_size: usize, out: &mut Vec<u8>, limit: u64) -> R<usize> {
    check_header(h)?;
    let lit_at = (at + header_size) as u64;
    let lmd_at = lit_at + h.n_literal_payload;
    let end = lmd_at + h.n_lmd_payload;
    if end > d.len() as u64 {
        return Err(BAD);
    }
    let literals = fse_literals(d, lit_at as usize, h)?;
    let a = L_SYMBOLS;
    let b = a + M_SYMBOLS;
    let c = b + D_SYMBOLS;
    let l_t = value_table(L_STATES, &h.freq[..a], &L_EXTRA, &L_BASE);
    let m_t = value_table(M_STATES, &h.freq[a..b], &M_EXTRA, &M_BASE);
    let d_t = value_table(D_STATES, &h.freq[b..c], &D_EXTRA, &D_BASE);
    let mut rd = FseReader::new(d, end as usize, lmd_at as usize, h.lmd_bits)?;
    let (mut ls, mut ms, mut ds) = (h.l_state as i64, h.m_state as i64, h.d_state as i64);
    let mut lit = 0usize;
    let mut d_prev: i64 = -1;
    let block_start = out.len() as u64;
    let block_cap = block_start + h.n_raw;
    for _ in 0..h.n_matches {
        rd.flush()?;
        let (tb, vb, delta, base) = l_t[ls as usize];
        let sv = rd.pull(tb)?;
        ls = delta + (sv >> vb) as i64;
        let length = (base + (sv & ((1u64 << vb) - 1))) as usize;
        let (tb, vb, delta, base) = m_t[ms as usize];
        let sv = rd.pull(tb)?;
        ms = delta + (sv >> vb) as i64;
        let mat = (base + (sv & ((1u64 << vb) - 1))) as usize;
        let (tb, vb, delta, base) = d_t[ds as usize];
        let sv = rd.pull(tb)?;
        ds = delta + (sv >> vb) as i64;
        let dist = base + (sv & ((1u64 << vb) - 1));
        if dist != 0 {
            d_prev = dist as i64;
        }
        if ls < 0 || ms < 0 || ds < 0 || ls >= L_STATES as i64 || ms >= M_STATES as i64 || ds >= D_STATES as i64 {
            return Err(BAD);
        }
        if lit + length > literals.len() {
            return Err(BAD);
        }
        // Python appends, then refuses if the block or the stream ran past
        // its size; refusing before appending is the same outcome.
        let grown = out.len() as u64 + length as u64 + mat as u64;
        if grown > limit || grown > block_cap {
            return Err(BAD);
        }
        extend(out, &literals[lit..lit + length])?;
        lit += length;
        if mat > 0 {
            if d_prev <= 0 || d_prev as u64 > out.len() as u64 {
                return Err(BAD);
            }
            copy_match(out, d_prev as usize, mat)?;
        }
    }
    if out.len() as u64 != block_cap {
        return Err(BAD);
    }
    Ok(end as usize)
}

pub fn lzfse(d: &[u8], max_size: u64) -> R<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        if at + 4 > d.len() {
            return Err(BAD);
        }
        let magic = &d[at..at + 4];
        match magic {
            b"bvx$" => return Ok(out),
            b"bvx-" => {
                if at + 8 > d.len() {
                    return Err(BAD);
                }
                let n = rd_u32(d, at + 4) as usize;
                if at + 8 + n > d.len() {
                    return Err(BAD);
                }
                if (out.len() + n) as u64 > max_size {
                    return Err(BAD);
                }
                extend(&mut out, &d[at + 8..at + 8 + n])?;
                at += 8 + n;
            }
            b"bvxn" => {
                if at + 12 > d.len() {
                    return Err(BAD);
                }
                let n_raw = rd_u32(d, at + 4) as usize;
                let n_payload = rd_u32(d, at + 8) as usize;
                if at + 12 + n_payload > d.len() {
                    return Err(BAD);
                }
                if (out.len() + n_raw) as u64 > max_size {
                    return Err(BAD);
                }
                let got = lzvn(&d[at + 12..at + 12 + n_payload], n_raw)?;
                if got.len() != n_raw {
                    return Err(BAD);
                }
                extend(&mut out, &got)?;
                at += 12 + n_payload;
            }
            b"bvx1" | b"bvx2" => {
                let (h, size) = if magic == b"bvx1" { unpack_v1(d, at)? } else { unpack_v2(d, at)? };
                if out.len() as u64 + h.n_raw > max_size {
                    return Err(BAD);
                }
                at = fse_block(d, at, &h, size, &mut out, max_size)?;
            }
            _ => return Err(BAD),
        }
    }
}

// -- Snappy and LZ4 (AFF4 chunks) ---------------------------------------------

pub fn snappy(d: &[u8], limit: u64) -> R<Vec<u8>> {
    let n = d.len();
    let mut pos = 0usize;
    let mut size: u64 = 0;
    let mut shift = 0u32;
    loop {
        if pos >= n || shift > 35 {
            return Err(BAD);
        }
        let b = d[pos];
        pos += 1;
        size |= ((b & 0x7F) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    if size > limit {
        return Err(BAD);
    }
    let size = size as usize;
    let mut out = Vec::new();
    reserve(&mut out, size.min(1 << 24))?;
    while pos < n {
        let tag = d[pos];
        pos += 1;
        let kind = tag & 3;
        if kind == 0 {
            let mut length = (tag >> 2) as usize;
            if length >= 60 {
                let extra = length - 59;
                if pos + extra > n {
                    return Err(BAD);
                }
                length = le_bytes(&d[pos..pos + extra]) as usize;
                pos += extra;
            }
            length += 1;
            if pos + length > n || out.len() + length > size {
                return Err(BAD);
            }
            extend(&mut out, &d[pos..pos + length])?;
            pos += length;
        } else {
            let (length, offset);
            if kind == 1 {
                if pos + 1 > n {
                    return Err(BAD);
                }
                length = 4 + ((tag >> 2) & 7) as usize;
                offset = (((tag >> 5) as usize) << 8) | d[pos] as usize;
                pos += 1;
            } else if kind == 2 {
                if pos + 2 > n {
                    return Err(BAD);
                }
                length = (tag >> 2) as usize + 1;
                offset = d[pos] as usize | (d[pos + 1] as usize) << 8;
                pos += 2;
            } else {
                if pos + 4 > n {
                    return Err(BAD);
                }
                length = (tag >> 2) as usize + 1;
                offset = le_bytes(&d[pos..pos + 4]) as usize;
                pos += 4;
            }
            if offset == 0 || offset > out.len() || out.len() + length > size {
                return Err(BAD);
            }
            copy_match(&mut out, offset, length)?;
        }
    }
    if out.len() != size {
        return Err(BAD);
    }
    Ok(out)
}

pub fn lz4_block(d: &[u8], limit: u64) -> R<Vec<u8>> {
    let n = d.len();
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < n {
        let token = d[pos];
        pos += 1;
        let mut length = (token >> 4) as usize;
        if length == 15 {
            loop {
                if pos >= n {
                    return Err(BAD);
                }
                let b = d[pos];
                pos += 1;
                length += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if pos + length > n || (out.len() + length) as u64 > limit {
            return Err(BAD);
        }
        extend(&mut out, &d[pos..pos + length])?;
        pos += length;
        if pos == n {
            break;
        }
        if pos + 2 > n {
            return Err(BAD);
        }
        let offset = d[pos] as usize | (d[pos + 1] as usize) << 8;
        pos += 2;
        let mut length = (token & 15) as usize;
        if length == 15 {
            loop {
                if pos >= n {
                    return Err(BAD);
                }
                let b = d[pos];
                pos += 1;
                length += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        length += 4;
        if (out.len() + length) as u64 > limit || offset == 0 || offset > out.len() {
            return Err(BAD);
        }
        copy_match(&mut out, offset, length)?;
    }
    Ok(out)
}

// -- checksums ------------------------------------------------------------------

const fn crc32c_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = (c >> 1) ^ if c & 1 != 0 { 0x82F6_3B78 } else { 0 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut s = 1;
    while s < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            i += 1;
        }
        s += 1;
    }
    t
}

static CRC32C: [[u32; 256]; 8] = crc32c_tables();

/// CRC-32C (Castagnoli), continuing from `crc` the way `vhdx.crc32c(data,
/// crc)` does (pre- and post-inverted). Slicing-by-8.
pub fn crc32c(data: &[u8], crc: u32) -> u32 {
    let t = &CRC32C;
    let mut c = !crc;
    let mut chunks = data.chunks_exact(8);
    for ch in &mut chunks {
        let lo = c ^ u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        c = t[7][(lo & 0xFF) as usize]
            ^ t[6][((lo >> 8) & 0xFF) as usize]
            ^ t[5][((lo >> 16) & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][ch[4] as usize]
            ^ t[2][ch[5] as usize]
            ^ t[1][ch[6] as usize]
            ^ t[0][ch[7] as usize];
    }
    for &b in chunks.remainder() {
        c = t[0][((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// APFS object checksum over data[8:] (zero-padded to whole 32-bit words),
/// as `apfs.fletcher64` computes it.
pub fn fletcher64(data: &[u8]) -> u64 {
    const M: u64 = 0xFFFF_FFFF;
    let body = if data.len() > 8 { &data[8..] } else { &[][..] };
    let (mut s1, mut s2) = (0u64, 0u64);
    let mut words = body.chunks_exact(4);
    for w in &mut words {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % M;
        s2 = (s2 + s1) % M;
    }
    let rem = words.remainder();
    if !rem.is_empty() {
        let mut w = [0u8; 4];
        w[..rem.len()].copy_from_slice(rem);
        s1 = (s1 + u32::from_le_bytes(w) as u64) % M;
        s2 = (s2 + s1) % M;
    }
    let c1 = M - ((s1 + s2) % M);
    let c2 = M - ((s1 + c1) % M);
    (c2 << 32) | c1
}

// -- C ABI ------------------------------------------------------------------------

unsafe fn input<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if data.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(data, len))
    }
}

/// Hand a decoded buffer to the caller, who copies it and then gives it
/// back with `strata_free`. An empty result is (NULL, 0).
unsafe fn hand_back(res: R<Vec<u8>>, out: *mut *mut u8, out_len: *mut usize) -> i32 {
    if out.is_null() || out_len.is_null() {
        return STRATA_ERR_PARAMS;
    }
    *out = std::ptr::null_mut();
    *out_len = 0;
    match res {
        Err(code) => code,
        Ok(v) => {
            if !v.is_empty() {
                let b = v.into_boxed_slice();
                *out_len = b.len();
                *out = Box::into_raw(b) as *mut u8;
            }
            STRATA_OK
        }
    }
}

/// Free a buffer returned by one of the decoders below.
#[no_mangle]
pub unsafe extern "C" fn strata_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
    }
}

macro_rules! decoder {
    ($(#[$m:meta])* $name:ident, |$d:ident, $p:ident| $body:expr) => {
        $(#[$m])*
        #[no_mangle]
        pub unsafe extern "C" fn $name(
            data: *const u8,
            data_len: usize,
            $p: u64,
            out: *mut *mut u8,
            out_len: *mut usize,
        ) -> i32 {
            let $d = match input(data, data_len) {
                Some(s) => s,
                None => return STRATA_ERR_PARAMS,
            };
            hand_back($body, out, out_len)
        }
    };
}

decoder!(
    /// LZNT1; `expected` = u64::MAX means "no expected size".
    strata_lznt1_decompress, |d, expected| lznt1(
        d,
        if expected == u64::MAX { None } else { Some(expected as usize) }
    )
);
decoder!(
    /// LZXpress Huffman to exactly `expected` bytes.
    strata_lzxpress_decompress, |d, expected| lzxpress(d, expected as usize)
);
decoder!(
    /// LZVN to at most `out_size` bytes.
    strata_lzvn_decode, |d, out_size| lzvn(d, out_size as usize)
);
decoder!(
    /// An LZFSE stream, refused past `max_size` bytes.
    strata_lzfse_decode, |d, max_size| lzfse(d, max_size)
);
decoder!(
    /// One raw Snappy block, refused past `limit` bytes.
    strata_snappy_decompress, |d, limit| snappy(d, limit)
);
decoder!(
    /// One LZ4 block, refused past `limit` bytes.
    strata_lz4_block_decompress, |d, limit| lz4_block(d, limit)
);

/// CRC-32C of `data`, continuing from `crc`.
#[no_mangle]
pub unsafe extern "C" fn strata_crc32c(data: *const u8, data_len: usize, crc: u32, out: *mut u32) -> i32 {
    let d = match input(data, data_len) {
        Some(s) => s,
        None => return STRATA_ERR_PARAMS,
    };
    if out.is_null() {
        return STRATA_ERR_PARAMS;
    }
    *out = crc32c(d, crc);
    STRATA_OK
}

/// APFS Fletcher-64 of `data` (the checksum field, data[0:8], is skipped).
#[no_mangle]
pub unsafe extern "C" fn strata_fletcher64(data: *const u8, data_len: usize, out: *mut u64) -> i32 {
    let d = match input(data, data_len) {
        Some(s) => s,
        None => return STRATA_ERR_PARAMS,
    };
    if out.is_null() {
        return STRATA_ERR_PARAMS;
    }
    *out = fletcher64(d);
    STRATA_OK
}

/// Known answers for the self-test; false if any differs.
pub fn selftest() -> bool {
    // CRC-32C check value (RFC 3720 B.4 / the usual "123456789").
    if crc32c(b"123456789", 0) != 0xE306_9283 {
        return false;
    }
    // Continuation must equal one pass.
    if crc32c(b"56789", crc32c(b"1234", 0)) != 0xE306_9283 {
        return false;
    }
    // A zero 4096-byte APFS block with checksum field ignored: all sums 0.
    if fletcher64(&[0u8; 4096]) != 0xFFFF_FFFF_FFFF_FFFF {
        return false;
    }
    if fletcher64(b"\0\0\0\0\0\0\0\0\x01\0\0\0\x02\0\0\0") != SELFTEST_FLETCHER {
        return false;
    }
    // Snappy: 9-byte "abcdabcda" as literal "abcd" + copy(4 back, 5).
    match snappy(b"\x09\x0cabcd\x05\x04", 64) {
        Ok(v) if v == b"abcdabcda" => {}
        _ => return false,
    }
    // LZ4: literal "abcd" then match offset 4 length 5 (token 0x41).
    match lz4_block(b"\x41abcd\x04\x00", 64) {
        Ok(v) if v == b"abcdabcda" => {}
        _ => return false,
    }
    // LZVN: two literals "ab" (0xE2), then an overlapping match (sml_m 5)
    // needs a distance: use sml_d with 0 literals, match 3, distance 2.
    match lzvn(b"\xe2ab\x00\x02\x06", 64) {
        Ok(v) if v == b"ababa" => {}
        _ => return false,
    }
    // LZNT1 chunk: "abc" then a back-reference (from tests/test_fs_ntfs.py).
    match lznt1(b"\x05\xb0\x08abc\x06\x20", None) {
        Ok(v) if v == SELFTEST_LZNT1 => {}
        _ => return false,
    }
    true
}

// What the pure-Python implementations return for the same inputs
// (tests/test_native_codecs.py SelftestVectors pins them on that side).
const SELFTEST_FLETCHER: u64 = 0x0000_0004_FFFF_FFF8;
const SELFTEST_LZNT1: &[u8] = b"abcabcabcabc";
