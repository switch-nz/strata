//! NTFS file listing: a run of consecutive MFT records at a time, for
//! `NtfsFS.build_tree` in `engine/fs/ntfs.py`.
//!
//! For each record this gives what `MftRecord` and `_add_node_py` would
//! have put in the file tree. Anything unusual is handed back (`null`) and
//! read by the Python code instead: a record with an $ATTRIBUTE_LIST (its
//! attributes continue in other records), a run list that points outside
//! the volume, or an attribute header cut off by the end of the record
//! (Python records a finding for both), or a file with more than one name
//! (hard links). So the wording of findings and errors, and their
//! order, always come from the Python code. tests/test_native_ntfs.py checks
//! that the two agree.
//!
//! JSON out: `{"t": [null, "time", ...], "r": [entry, ...]}`, one entry per
//! record: `0` (not a file: an empty or extension record), `null` (read it
//! in Python), or `[name or null, flags, size, parent, created, modified,
//! accessed, mft_modified, fn_created, fn_modified, fn_accessed,
//! fn_mft_modified, [[stream, size], ...]]` with each time an index into `t`. `flags` has the record's sequence number
//! above the flags, and `parent` is the whole reference: the folder's record
//! number with, in its top 16 bits, the sequence number that record had.

use std::collections::HashMap;
use std::fmt::Write;

use crate::evtx::{filetime, json_str, slice, utf16_replace};
use crate::{STRATA_ERR_OOM, STRATA_ERR_PARAMS, STRATA_OK};

const STANDARD_INFORMATION: u32 = 0x10;
const ATTRIBUTE_LIST: u32 = 0x20;
const FILE_NAME: u32 = 0x30;
const DATA: u32 = 0x80;
const REF_MASK: u64 = 0xFFFF_FFFF_FFFF;
const ROOT: u64 = 5;

// Mirror of the _ROW_* flags in engine/fs/ntfs.py.
const F_DIR: u32 = 1;
const F_DELETED: u32 = 2;
const F_RESIDENT: u32 = 4;
const F_FIXUP_OK: u32 = 8;
const F_HAS_NAMES: u32 = 16;

/// The record needs the Python code.
struct HandBack;
type R<T> = Result<T, HandBack>;

fn bytes<const N: usize>(b: &[u8], at: usize) -> R<[u8; N]> {
    at.checked_add(N)
        .and_then(|end| b.get(at..end))
        .and_then(|s| s.try_into().ok())
        .ok_or(HandBack)
}

fn u16_at(b: &[u8], at: usize) -> R<usize> {
    Ok(u16::from_le_bytes(bytes(b, at)?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> R<u32> {
    Ok(u32::from_le_bytes(bytes(b, at)?))
}

fn u64_at(b: &[u8], at: usize) -> R<u64> {
    Ok(u64::from_le_bytes(bytes(b, at)?))
}

/// `apply_fixups`: puts back the last two bytes of each sector, and tells
/// whether every sector carried the expected check value.
fn apply_fixups(raw: &[u8], out: &mut Vec<u8>, sector: usize) -> R<bool> {
    out.clear();
    out.extend_from_slice(raw);
    let (usa, count) = (u16_at(raw, 4)?, u16_at(raw, 6)?);
    if count == 0 || usa + count * 2 > raw.len() {
        return Ok(false);
    }
    let usn = &raw[usa..usa + 2];
    let mut ok = true;
    for i in 1..count {
        let end = i * sector;
        if end > raw.len() {
            break;
        }
        ok &= &out[end - 2..end] == usn;
        out[end - 2..end].copy_from_slice(&raw[usa + i * 2..usa + i * 2 + 2]);
    }
    Ok(ok)
}

/// Reads a run list only to find out whether `decode_runlist` would report
/// a finding about it.
fn check_runlist(d: &[u8], clusters: u64) -> R<()> {
    let int = |at: usize, n: usize, signed: bool| -> i128 {
        let fill = if signed && d[at + n - 1] & 0x80 != 0 { 0xFF } else { 0 };
        let mut b = [fill; 16];
        b[..n].copy_from_slice(&d[at..at + n]);
        i128::from_le_bytes(b)
    };
    let clusters = clusters as i128;
    let mut i = 0;
    let mut lcn: i128 = 0;
    while i < d.len() && d[i] != 0 {
        let (len_size, off_size) = ((d[i] & 15) as usize, (d[i] >> 4) as usize);
        i += 1;
        if len_size == 0 || i + len_size + off_size > d.len() {
            break;
        }
        if off_size > 0 {
            let length = int(i, len_size, false);
            let delta = int(i + len_size, off_size, true);
            lcn = lcn.checked_add(delta).ok_or(HandBack)?;
            let end = lcn.checked_add(length).ok_or(HandBack)?;
            if lcn < 0 || (clusters != 0 && (length > clusters || end > clusters)) {
                return Err(HandBack);
            }
        }
        i += len_size + off_size;
    }
    Ok(())
}

#[derive(Default)]
struct Times {
    index: HashMap<u64, usize>,
    text: Vec<String>,
}

impl Times {
    /// Index of a FILETIME's text in "t"; 0 when it has none.
    fn put(&mut self, v: u64) -> usize {
        if v == 0 {
            return 0;
        }
        if let Some(&i) = self.index.get(&v) {
            return i;
        }
        let i = match filetime(v) {
            Some(s) => {
                self.text.push(s);
                self.text.len()
            }
            None => 0,
        };
        self.index.insert(v, i);
        i
    }
}

struct Name {
    parent: u64,
    text: String,
    namespace: u8,
    /// Created, modified, record changed, accessed.
    times: [u64; 4],
}

/// One record's entry, or None when it is not a file or folder of its own.
fn record(raw: &[u8], buf: &mut Vec<u8>, sector: usize, clusters: u64,
          times: &mut Times, out: &mut String) -> R<Option<()>> {
    if raw.len() < 48 || &raw[..4] != b"FILE" {
        return Ok(None);
    }
    let fixup_ok = apply_fixups(raw, buf, sector)?;
    let b: &[u8] = buf;
    let extension = u64_at(b, 32)? & REF_MASK != 0;
    let record_flags = u16_at(b, 22)?;

    let mut si = [0u64; 4];
    let mut names: Vec<Name> = Vec::new();
    let mut size: Option<u64> = None;
    let mut resident = true;
    let mut streams: Vec<(String, u64)> = Vec::new();

    let mut off = u16_at(b, 20)?;
    for _ in 0..512 {
        if off + 4 > b.len() {
            break;
        }
        let kind = u32_at(b, off)?;
        if kind == 0xFFFF_FFFF || off + 16 > b.len() {
            break;
        }
        let length = u32_at(b, off + 4)? as usize;
        if length < 16 || length > b.len() - off {
            break;
        }
        if kind == ATTRIBUTE_LIST {
            return Err(HandBack);
        }
        let end = off + length;
        let non_resident = b[off + 8] != 0;
        let mut body: &[u8] = &[];
        let real_size;
        if non_resident {
            real_size = u64_at(b, off + 48)?;
            let runs = off + u16_at(b, off + 32)?;
            if runs < end {
                check_runlist(&b[runs..end], clusters)?;
            }
        } else {
            let len = u32_at(b, off + 16)? as usize;
            let at = u16_at(b, off + 20)?;
            body = slice(b, off + at, len);
            if kind == FILE_NAME && body.len() >= 66 {
                // A name longer than the declared content, but inside the
                // attribute, is read whole rather than cut short.
                let need = 66 + body[64] as usize * 2;
                if len < need && at + need <= length {
                    body = slice(b, off + at, need);
                }
            }
            real_size = body.len() as u64;
        }
        match kind {
            STANDARD_INFORMATION if !non_resident && body.len() >= 48 => {
                for (k, t) in si.iter_mut().enumerate() {
                    *t = u64_at(body, k * 8)?;
                }
            }
            FILE_NAME if !non_resident && body.len() >= 66 => {
                let namespace = body[65];
                names.push(Name {
                    parent: u64_at(body, 0)?,
                    text: utf16_replace(slice(body, 66, body[64] as usize * 2)),
                    namespace,
                    times: [u64_at(body, 8)?, u64_at(body, 16)?,
                            u64_at(body, 24)?, u64_at(body, 32)?],
                });
            }
            DATA => {
                resident &= !non_resident;
                let name_at = off + u16_at(b, off + 10)?;
                let name = utf16_replace(slice(b, name_at, b[off + 9] as usize * 2));
                if !name.is_empty() {
                    streams.push((name, real_size));
                } else if size.is_none() {
                    size = Some(real_size);
                }
            }
            _ => {}
        }
        off = end;
    }
    // Hard links: Python lists the file under each of its names.
    if !extension && names.iter().filter(|n| n.namespace != 2).count() > 1 {
        return Err(HandBack);
    }
    // Only now: an extension record's run lists can carry findings too.
    if extension {
        return Ok(None);
    }

    // The record's sequence number goes above the flags.
    let mut flags = (u16_at(b, 16)? as u32) << 16;
    for (on, bit) in [
        (record_flags & 2 != 0, F_DIR),
        (record_flags & 1 == 0, F_DELETED),
        (resident, F_RESIDENT),
        (fixup_ok, F_FIXUP_OK),
        (!names.is_empty(), F_HAS_NAMES),
    ] {
        if on {
            flags |= bit;
        }
    }
    let best = [3u8, 1, 0, 2]
        .iter()
        .find_map(|ns| names.iter().find(|n| n.namespace == *ns))
        .or(names.first());
    out.push('[');
    match best {
        Some(n) => json_str(out, &n.text),
        None => out.push_str("null"),
    }
    // The times of the name the file is listed under.
    let of = best.map_or([0; 4], |n| n.times);
    // $STANDARD_INFORMATION holds created, modified, record changed, accessed.
    let _ = write!(
        out, ",{},{},{},{},{},{},{},{},{},{},{},[",
        flags, size.unwrap_or(0), best.map_or(ROOT, |n| n.parent),
        times.put(si[0]), times.put(si[1]), times.put(si[3]), times.put(si[2]),
        times.put(of[0]), times.put(of[1]), times.put(of[3]), times.put(of[2]),
    );
    for (k, (name, size)) in streams.iter().enumerate() {
        out.push_str(if k > 0 { ",[" } else { "[" });
        json_str(out, name);
        let _ = write!(out, ",{}]", size);
    }
    out.push_str("]]");
    Ok(Some(()))
}

/// The tree entries of the whole records in `data`, as the JSON described
/// at the top, in a buffer the caller frees with `strata_free`.
#[no_mangle]
pub unsafe extern "C" fn strata_ntfs_tree_rows(
    data: *const u8,
    data_len: usize,
    record_size: usize,
    sector_size: usize,
    cluster_count: u64,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // A sector under two bytes has no room for a check value; Python has
    // its own answer for a boot record that claims one.
    if data.is_null() || out.is_null() || out_len.is_null() || record_size < 48
        || sector_size < 2 || data_len % record_size != 0
    {
        return STRATA_ERR_PARAMS;
    }
    let d = std::slice::from_raw_parts(data, data_len);
    let mut s = String::new();
    if s.try_reserve(data_len / record_size * 160 + 32).is_err() {
        return STRATA_ERR_OOM;
    }
    let mut times = Times::default();
    let mut buf = Vec::new();
    s.push_str("{\"r\":[");
    for (k, raw) in d.chunks_exact(record_size).enumerate() {
        if k > 0 {
            s.push(',');
        }
        let start = s.len();
        match record(raw, &mut buf, sector_size, cluster_count, &mut times, &mut s) {
            Ok(Some(())) => {}
            Ok(None) => s.push('0'),
            Err(HandBack) => {
                s.truncate(start);
                s.push_str("null");
            }
        }
    }
    s.push_str("],\"t\":[null");
    for t in &times.text {
        s.push(',');
        json_str(&mut s, t);
    }
    s.push_str("]}");
    let b = s.into_bytes().into_boxed_slice();
    *out_len = b.len();
    *out = Box::into_raw(b) as *mut u8;
    STRATA_OK
}
