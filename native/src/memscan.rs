//! The AES key-schedule candidate scan of `engine/memkeys.py`
//! (`_candidates`), run over every captured page of a memory image.
//!
//! For each pair (near, far) in ((12, 16), (28, 32)) the pure-Python code
//! forms rel[i] = c[i] ^ c[i + near] ^ c[i + far] (bytes past the end read
//! as zero) and finds, left to right and without overlap, every place where
//! ten 16-byte groups in a row each start with twelve zero bytes (the regex
//! `(?:\x00{12}[\x00-\xff]{4}){10}`). A match at m gives candidate offsets
//! m - 4 and m when they are not negative and the 16 chunk bytes there hold
//! at least 8 distinct values. The result is the sorted set of offsets.
//! `_candidates_py` stays the reference; tests/test_native_memscan.py checks
//! the two agree.

use crate::{STRATA_ERR_PARAMS, STRATA_OK};

const GROUPS: usize = 10;
const GROUP: usize = 16;
const ZEROS: usize = 12;
const RUN: usize = GROUPS * GROUP;

fn distinct_at_least(s: &[u8], want: u32) -> bool {
    let mut seen = [0u64; 4];
    let mut n = 0u32;
    for &b in s {
        let (w, bit) = ((b >> 6) as usize, 1u64 << (b & 63));
        if seen[w] & bit == 0 {
            seen[w] |= bit;
            n += 1;
            if n >= want {
                return true;
            }
        }
    }
    false
}

#[inline]
fn load(c: &[u8], i: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&c[i..i + 8]);
    u64::from_le_bytes(b)
}

#[inline]
fn has_zero_byte(w: u64) -> bool {
    (w.wrapping_sub(0x0101_0101_0101_0101) & !w & 0x8080_8080_8080_8080) != 0
}

pub fn candidates(c: &[u8]) -> Vec<u64> {
    let n = c.len();
    let mut out: Vec<u64> = Vec::new();
    if n < RUN {
        return out;
    }
    for &(near, far) in &[(12usize, 16usize), (28, 32)] {
        // rel[i], with bytes past the end of the chunk read as zero.
        let rel = |i: usize| -> u8 {
            let b = if i + near < n { c[i + near] } else { 0 };
            let d = if i + far < n { c[i + far] } else { 0 };
            c[i] ^ b ^ d
        };
        let matches = |p: usize| -> bool {
            (0..GROUPS).all(|k| (0..ZEROS).all(|j| rel(p + k * GROUP + j) == 0))
        };
        let mut p = 0usize;
        while p + RUN <= n {
            // Fast path: a match must start with rel[p] == 0, so eight
            // positions with no zero rel byte among them are all skipped.
            if p + far + 8 <= n {
                let w = load(c, p) ^ load(c, p + near) ^ load(c, p + far);
                if !has_zero_byte(w) {
                    p += 8;
                    continue;
                }
            }
            if !matches(p) {
                p += 1;
                continue;
            }
            for back in [4usize, 0] {
                if p >= back {
                    let a = p - back;
                    let end = (a + 16).min(n);
                    if distinct_at_least(&c[a..end], 8) {
                        out.push(a as u64);
                    }
                }
            }
            p += RUN;
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Candidate offsets for `data`, as little-endian u64s in a buffer the
/// caller frees with `strata_free` (NULL, 0 when there are none).
#[no_mangle]
pub unsafe extern "C" fn strata_aes_schedule_candidates(
    data: *const u8,
    data_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() || (data.is_null() && data_len > 0) {
        return STRATA_ERR_PARAMS;
    }
    let d: &[u8] = if data_len == 0 { &[] } else { std::slice::from_raw_parts(data, data_len) };
    let found = candidates(d);
    let mut bytes = Vec::new();
    if bytes.try_reserve(found.len() * 8).is_err() {
        return crate::STRATA_ERR_OOM;
    }
    for v in found {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    *out = std::ptr::null_mut();
    *out_len = 0;
    if !bytes.is_empty() {
        let b = bytes.into_boxed_slice();
        *out_len = b.len();
        *out = Box::into_raw(b) as *mut u8;
    }
    STRATA_OK
}

/// A known answer: the AES-128 schedule of 00 01 .. 0f (FIPS-197 C.1 key)
/// embedded in noise is found at its offset.
pub fn selftest() -> bool {
    // FIPS-197 A.1 expansion of 2b7e1516 28aed2a6 abf71588 09cf4f3c,
    // first 3 round keys are enough to make the test cheap but the scan
    // needs all 11, so the whole schedule is given.
    const KS: [u8; 176] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1, 0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c, 0x76, 0x05,
        0xf2, 0xc2, 0x95, 0xf2, 0x7a, 0x96, 0xb9, 0x43, 0x59, 0x35, 0x80, 0x7a, 0x73, 0x59, 0xf6, 0x7f,
        0x3d, 0x80, 0x47, 0x7d, 0x47, 0x16, 0xfe, 0x3e, 0x1e, 0x23, 0x7e, 0x44, 0x6d, 0x7a, 0x88, 0x3b,
        0xef, 0x44, 0xa5, 0x41, 0xa8, 0x52, 0x5b, 0x7f, 0xb6, 0x71, 0x25, 0x3b, 0xdb, 0x0b, 0xad, 0x00,
        0xd4, 0xd1, 0xc6, 0xf8, 0x7c, 0x83, 0x9d, 0x87, 0xca, 0xf2, 0xb8, 0xbc, 0x11, 0xf9, 0x15, 0xbc,
        0x6d, 0x88, 0xa3, 0x7a, 0x11, 0x0b, 0x3e, 0xfd, 0xdb, 0xf9, 0x86, 0x41, 0xca, 0x00, 0x93, 0xfd,
        0x4e, 0x54, 0xf7, 0x0e, 0x5f, 0x5f, 0xc9, 0xf3, 0x84, 0xa6, 0x4f, 0xb2, 0x4e, 0xa6, 0xdc, 0x4f,
        0xea, 0xd2, 0x73, 0x21, 0xb5, 0x8d, 0xba, 0xd2, 0x31, 0x2b, 0xf5, 0x60, 0x7f, 0x8d, 0x29, 0x2f,
        0xac, 0x77, 0x66, 0xf3, 0x19, 0xfa, 0xdc, 0x21, 0x28, 0xd1, 0x29, 0x41, 0x57, 0x5c, 0x00, 0x6e,
        0xd0, 0x14, 0xf9, 0xa8, 0xc9, 0xee, 0x25, 0x89, 0xe1, 0x3f, 0x0c, 0xc8, 0xb6, 0x63, 0x0c, 0xa6,
    ];
    let mut buf = [0u8; 512];
    let mut x: u32 = 0x1234_5678;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
    buf[100..276].copy_from_slice(&KS);
    candidates(&buf).contains(&100)
}
