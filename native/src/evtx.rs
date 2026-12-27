//! Windows event log (EVTX) binary XML, decoded record by record the way
//! `engine/evtx.py` does it (`_parse_fragment`, `_template_instance`,
//! `_value`, `_array`, `_text_token`, `_attr_value`, `_flatten`, `_put`).
//!
//! The pure-Python decoder stays the reference. Python values have no exact
//! counterpart in a few corners (a character reference to a lone surrogate,
//! a float written into text, a binary-XML value used as an attribute,
//! comparing a float with an integer), and Python raises an exception in a
//! few others (a substitution token cut short, adding text to a number).
//! In every such case this decoder gives up on the record (`null` in the
//! output) and `engine/evtx.py` decodes that record in Python, so what an
//! examiner sees, findings included, is always what the pure path gives.
//! tests/test_native_evtx.py checks that on real and damaged logs.
//!
//! Output, for one chunk and a list of record spans: a JSON array with one
//! entry per span: `null` (decode it in Python), or `[fields, unsupported,
//! summary]` where `fields` is the flattened record (an object, keys in the
//! order `_flatten` inserts them) or `null` when the record has no root
//! element, `unsupported` is the root's sorted `_unsupported` list or
//! `null`, and `summary` is the value `_summarise` picks for each of
//! SUMMARY_KEYS (the first field whose name ends so), or `null` with no
//! fields.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::fmt::Write as _;
use std::rc::Rc;

use crate::{STRATA_ERR_OOM, STRATA_ERR_PARAMS, STRATA_OK};

/// FNV-1a: the maps here are small and keyed by short strings or offsets,
/// where SipHash's start-up cost dominated.
#[derive(Default)]
struct Fnv(u64);

impl Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 { 0xcbf2_9ce4_8422_2325 } else { self.0 };
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<Fnv>>;

// -- Python-like values -----------------------------------------------------------

#[derive(Clone, Debug)]
enum Val {
    None,
    Str(Rc<str>),
    Int(i128),
    Float(f64),
    Bool(bool),
    List(Vec<Val>),
    Elem(Rc<El>),
}

#[derive(Clone, Debug, Default)]
struct El {
    name: String,
    attrs: Vec<(String, Val)>,
    children: Vec<Rc<El>>,
    text: Option<Val>,
    unsupported: Option<Vec<String>>,
}

impl Val {
    fn s<T: Into<Rc<str>>>(t: T) -> Val {
        Val::Str(t.into())
    }
}

impl Default for Val {
    fn default() -> Self {
        Val::None
    }
}

/// Why decoding stopped. `Struct`, `Index` and `Value` are the Python
/// exceptions (struct.error, IndexError, ValueError) that some Python code
/// paths catch; `GiveUp` is anything else (a Python exception nothing below
/// the record catches, or a value this code cannot reproduce exactly): the
/// record is left to Python.
#[derive(Debug, Clone, Copy, PartialEq)]
enum E {
    Struct,
    Index,
    Value,
    GiveUp,
}

type R<T> = Result<T, E>;

fn truthy(v: &Val) -> bool {
    match v {
        Val::None => false,
        Val::Str(s) => !s.is_empty(),
        Val::Int(i) => *i != 0,
        Val::Float(f) => *f != 0.0,
        Val::Bool(b) => *b,
        Val::List(l) => !l.is_empty(),
        Val::Elem(_) => true,
    }
}

/// str(v), for the values whose str() this can write exactly.
fn py_str(v: &Val) -> R<String> {
    Ok(match v {
        Val::None => "None".to_string(),
        Val::Str(s) => s.to_string(),
        Val::Int(i) => i.to_string(),
        Val::Bool(true) => "True".to_string(),
        Val::Bool(false) => "False".to_string(),
        _ => return Err(E::GiveUp),
    })
}

/// a == b as Python compares them, where this can be sure.
fn py_eq(a: &Val, b: &Val) -> R<bool> {
    let num = |v: &Val| -> Option<i128> {
        match v {
            Val::Int(i) => Some(*i),
            Val::Bool(b) => Some(*b as i128),
            _ => None,
        }
    };
    Ok(match (a, b) {
        (Val::None, Val::None) => true,
        (Val::Str(x), Val::Str(y)) => x == y,
        (Val::Float(x), Val::Float(y)) => x == y,
        (Val::Float(_), Val::Int(_) | Val::Bool(_)) | (Val::Int(_) | Val::Bool(_), Val::Float(_)) => {
            return Err(E::GiveUp)
        }
        (Val::List(x), Val::List(y)) => {
            // Python compares list items by identity first, so a NaN held
            // twice can equal itself there; not worth reproducing.
            if x.iter().chain(y.iter()).any(|v| matches!(v, Val::Float(f) if f.is_nan())) {
                return Err(E::GiveUp);
            }
            if x.len() != y.len() {
                return Ok(false);
            }
            for (p, q) in x.iter().zip(y.iter()) {
                if !py_eq(p, q)? {
                    return Ok(false);
                }
            }
            true
        }
        (Val::Elem(_), _) | (_, Val::Elem(_)) => return Err(E::GiveUp),
        _ => match (num(a), num(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        },
    })
}

// -- byte helpers -------------------------------------------------------------------

fn u16_at(d: &[u8], at: usize) -> R<u32> {
    if at.checked_add(2).map_or(true, |e| e > d.len()) {
        return Err(E::Struct);
    }
    Ok(d[at] as u32 | (d[at + 1] as u32) << 8)
}

fn u32_at(d: &[u8], at: usize) -> R<u32> {
    if at.checked_add(4).map_or(true, |e| e > d.len()) {
        return Err(E::Struct);
    }
    Ok(u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]))
}

pub(crate) fn slice(d: &[u8], start: usize, len: usize) -> &[u8] {
    let s = start.min(d.len());
    let e = start.saturating_add(len).min(d.len());
    &d[s..e]
}

/// bytes.decode("utf-16-le", "replace").
pub(crate) fn utf16_replace(b: &[u8]) -> String {
    let even = b.len() & !1;
    let n_units = even / 2;
    let unit = |k: usize| u16::from_le_bytes([b[2 * k], b[2 * k + 1]]);
    let mut out: Vec<u8> = Vec::with_capacity(n_units + 4);
    let mut buf = [0u8; 4];
    let mut k = 0usize;
    let mut high_at_end = false;
    while k < n_units {
        let u = unit(k);
        if u < 0x80 {
            out.push(u as u8);
            k += 1;
            continue;
        }
        if (0xD800..0xDC00).contains(&u) {
            if k + 1 < n_units {
                let lo = unit(k + 1);
                if (0xDC00..0xE000).contains(&lo) {
                    let c = 0x10000 + (((u as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00);
                    // c is a valid scalar value by construction.
                    let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    k += 2;
                    continue;
                }
            } else if b.len() % 2 == 1 {
                high_at_end = true;
            }
            out.extend_from_slice("\u{FFFD}".as_bytes());
            k += 1;
            continue;
        }
        let ch = char::from_u32(u as u32).unwrap_or('\u{FFFD}'); // lone low surrogate
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        k += 1;
    }
    // A high surrogate in the last unit followed by one more byte is one
    // truncated sequence to Python: a single replacement character.
    if b.len() % 2 == 1 && !high_at_end {
        out.extend_from_slice("\u{FFFD}".as_bytes());
    }
    String::from_utf8(out).unwrap_or_default()
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &c in b {
        let _ = write!(s, "{:02x}", c);
    }
    s
}

// -- chunk --------------------------------------------------------------------------

struct Chunk<'a> {
    d: &'a [u8],
    names: RefCell<FastMap<u64, Rc<str>>>,
}

impl<'a> Chunk<'a> {
    fn name_at(&self, off: u64) -> R<Rc<str>> {
        if let Some(n) = self.names.borrow().get(&off) {
            return Ok(n.clone());
        }
        let d = self.d;
        if off + 8 > d.len() as u64 {
            return Ok(Rc::from(""));
        }
        let o = off as usize;
        let n_chars = u16_at(d, o + 6)? as usize;
        let name: Rc<str> = Rc::from(utf16_replace(slice(d, o + 8, n_chars * 2)));
        self.names.borrow_mut().insert(off, name.clone());
        Ok(name)
    }
}

// -- values -------------------------------------------------------------------------

pub(crate) fn filetime(v: u64) -> Option<String> {
    if v == 0 {
        return None;
    }
    let us = v / 10;
    let days = us / 86_400_000_000;
    let rem = us % 86_400_000_000;
    // Days from 1601-01-01 to a civil date (proleptic Gregorian).
    let base = days_from_civil(1601, 1, 1) + days as i64;
    let (y, m, d) = civil_from_days(base);
    if y > 9999 {
        return None;
    }
    let secs = rem / 1_000_000;
    let micro = rem % 1_000_000;
    let (h, mi, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    let mut out = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", y, m, d, h, mi, s);
    if micro != 0 {
        let _ = write!(out, ".{:06}", micro);
    }
    out.push('Z');
    Some(out)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn sid(raw: &[u8]) -> Option<String> {
    if raw.len() < 8 {
        return None;
    }
    let rev = raw[0];
    let count = raw[1] as usize;
    if raw.len() < 8 + count * 4 {
        return None;
    }
    let mut auth: u64 = 0;
    for &b in &raw[2..8] {
        auth = (auth << 8) | b as u64;
    }
    let mut s = format!("S-{}-{}-", rev, auth);
    for k in 0..count {
        let at = 8 + 4 * k;
        let v = u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        if k > 0 {
            s.push('-');
        }
        let _ = write!(s, "{}", v);
    }
    Some(s)
}

fn rstrip_nul(mut s: String) -> String {
    while s.ends_with('\0') {
        s.pop();
    }
    s
}

fn need(raw: &[u8], n: usize) -> R<()> {
    if raw.len() < n {
        Err(E::Struct)
    } else {
        Ok(())
    }
}

fn le(raw: &[u8], n: usize) -> u64 {
    let mut v = 0u64;
    for k in 0..n {
        v |= (raw[k] as u64) << (8 * k);
    }
    v
}

/// `_value` without its try: the errors it catches come back as Err.
fn value_inner(ch: &Chunk, vtype: u8, raw: &[u8], offset: Option<u64>, depth: u32) -> R<Val> {
    Ok(match vtype {
        0x00 => Val::None,
        0x01 => Val::s(rstrip_nul(utf16_replace(raw))),
        0x02 => Val::s(rstrip_nul(latin1(raw))),
        0x03 => {
            need(raw, 1)?;
            Val::Int(raw[0] as i8 as i128)
        }
        0x04 => {
            if raw.is_empty() {
                return Err(E::Index);
            }
            Val::Int(raw[0] as i128)
        }
        0x05 => {
            need(raw, 2)?;
            Val::Int(le(raw, 2) as u16 as i16 as i128)
        }
        0x06 => {
            need(raw, 2)?;
            Val::Int(le(raw, 2) as i128)
        }
        0x07 => {
            need(raw, 4)?;
            Val::Int(le(raw, 4) as u32 as i32 as i128)
        }
        0x08 => {
            need(raw, 4)?;
            Val::Int(le(raw, 4) as i128)
        }
        0x09 => {
            need(raw, 8)?;
            Val::Int(le(raw, 8) as i64 as i128)
        }
        0x0A => {
            need(raw, 8)?;
            Val::Int(le(raw, 8) as i128)
        }
        0x0B => {
            need(raw, 4)?;
            Val::Float(f32::from_bits(le(raw, 4) as u32) as f64)
        }
        0x0C => {
            need(raw, 8)?;
            Val::Float(f64::from_bits(le(raw, 8)))
        }
        0x0D => {
            need(raw, 4)?;
            Val::Bool(le(raw, 4) != 0)
        }
        0x0E => Val::s(hex(raw)),
        0x0F => {
            if raw.len() < 16 {
                return Err(E::Value);
            }
            let r = raw;
            Val::s(format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{}",
                r[3], r[2], r[1], r[0], r[5], r[4], r[7], r[6], r[8], r[9], hex(&r[10..16])
            ))
        }
        0x10 => {
            let mut h = String::new();
            for &b in raw.iter().rev() {
                let _ = write!(h, "{:02x}", b);
            }
            let t = h.trim_start_matches('0');
            Val::s(format!("0x{}", if t.is_empty() { "0" } else { t }))
        }
        0x11 => {
            need(raw, 8)?;
            let v = le(raw, 8);
            match filetime(v) {
                Some(s) => Val::s(s),
                // A number too large for a date is shown, not left out.
                None if v != 0 => Val::s(format!("0x{:x}", v)),
                None => Val::None,
            }
        }
        0x12 => {
            need(raw, 16)?;
            let w = |k: usize| le(&raw[2 * k..], 2);
            Val::s(format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                w(0), w(1), w(3), w(4), w(5), w(6), w(7)
            ))
        }
        0x13 => match sid(raw) {
            Some(s) => Val::s(s),
            None => Val::None,
        },
        0x14 => {
            need(raw, 4)?;
            Val::s(format!("0x{:x}", le(raw, 4)))
        }
        0x15 => {
            need(raw, 8)?;
            Val::s(format!("0x{:x}", le(raw, 8)))
        }
        0x21 => match parse_fragment(ch, raw, 0, &[], depth + 1, offset, false)?.0 {
            Some(el) => Val::Elem(Rc::new(el)),
            None => Val::None,
        },
        _ => {
            if raw.is_empty() {
                Val::None
            } else {
                Val::s(hex(raw))
            }
        }
    })
}

fn value(ch: &Chunk, vtype: u8, raw: &[u8], offset: Option<u64>, depth: u32) -> R<Val> {
    if vtype & 0x80 != 0 {
        return array(vtype & 0x7F, raw, ch);
    }
    match value_inner(ch, vtype, raw, offset, depth) {
        Ok(v) => Ok(v),
        Err(E::Struct) | Err(E::Index) | Err(E::Value) => Ok(Val::None),
        Err(e) => Err(e),
    }
}

fn array(base: u8, raw: &[u8], ch: &Chunk) -> R<Val> {
    if base == 0x01 || base == 0x02 {
        let mut text = if base == 0x01 {
            utf16_replace(&raw[..raw.len() & !1])
        } else {
            latin1(raw)
        };
        if text.ends_with('\0') {
            text.pop();
        }
        if text.is_empty() {
            return Ok(Val::List(Vec::new()));
        }
        return Ok(Val::List(text.split('\0').map(|s| Val::s(s.to_string())).collect()));
    }
    if base == 0x13 {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= raw.len() {
            let size = 8 + raw[pos + 1] as usize * 4;
            if pos + size > raw.len() {
                break;
            }
            out.push(match sid(&raw[pos..pos + size]) {
                Some(s) => Val::s(s),
                None => Val::None,
            });
            pos += size;
        }
        if pos < raw.len() {
            out.push(Val::s(hex(&raw[pos..])));
        }
        return Ok(Val::List(out));
    }
    let w = match base {
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
        0x09 | 0x0A | 0x0C | 0x11 | 0x15 => 8,
        0x0F | 0x12 => 16,
        _ => return Ok(Val::s(hex(raw))),
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + w <= raw.len() {
        out.push(value(ch, base, &raw[i..i + w], None, 0)?);
        i += w;
    }
    Ok(Val::List(out))
}

// -- binary XML -----------------------------------------------------------------------

const TOK_EOF: u8 = 0x00;
const TOK_OPEN_START: u8 = 0x01;
const TOK_CLOSE_START: u8 = 0x02;
const TOK_CLOSE_EMPTY: u8 = 0x03;
const TOK_END_ELEMENT: u8 = 0x04;
const TOK_VALUE: u8 = 0x05;
const TOK_ATTRIBUTE: u8 = 0x06;
const TOK_CDATA: u8 = 0x07;
const TOK_CHARREF: u8 = 0x08;
const TOK_ENTITYREF: u8 = 0x09;
const TOK_TEMPLATE: u8 = 0x0C;
const TOK_NORMAL_SUB: u8 = 0x0D;
const TOK_OPTIONAL_SUB: u8 = 0x0E;
const TOK_FRAGMENT: u8 = 0x0F;

fn is_text(base: u8) -> bool {
    matches!(base, TOK_VALUE | TOK_CHARREF | TOK_ENTITYREF | TOK_CDATA)
}

/// `_text_token`: (text or None, new pos).
fn text_token(ch: &Chunk, data: &[u8], pos: usize, data_offset: Option<u64>) -> R<(Option<String>, usize)> {
    let base = data[pos] & 0x0F;
    match base {
        TOK_VALUE => {
            let vtype = *data.get(pos + 1).ok_or(E::Index)?;
            if vtype != 0x01 {
                return Ok((None, pos));
            }
            let n = u16_at(data, pos + 2)? as usize;
            let start = pos + 4;
            Ok((Some(utf16_replace(slice(data, start, n * 2))), start + n * 2))
        }
        TOK_CHARREF => {
            let code = u16_at(data, pos + 1)?;
            match char::from_u32(code) {
                Some(c) => Ok((Some(c.to_string()), pos + 3)),
                None => Err(E::GiveUp), // a lone surrogate: Python str only
            }
        }
        TOK_ENTITYREF => {
            let name_off = u32_at(data, pos + 1)? as u64;
            let mut pos = pos + 5;
            let name = if name_off + 8 <= ch.d.len() as u64 {
                ch.name_at(name_off)?
            } else {
                Rc::from("")
            };
            if let Some(d) = data_offset {
                if name_off == d + pos as u64 {
                    let n_chars = u16_at(ch.d, name_off as usize + 6)? as usize;
                    pos += 10 + n_chars * 2;
                }
            }
            let t = match &*name {
                "quot" => "\"".to_string(),
                "amp" => "&".to_string(),
                "lt" => "<".to_string(),
                "gt" => ">".to_string(),
                "apos" => "'".to_string(),
                _ => format!("&{};", name),
            };
            Ok((Some(t), pos))
        }
        TOK_CDATA => {
            let n = u16_at(data, pos + 1)? as usize;
            let start = pos + 3;
            Ok((Some(utf16_replace(slice(data, start, n * 2))), start + n * 2))
        }
        _ => Ok((None, pos)),
    }
}

fn attr_value(ch: &Chunk, data: &[u8], mut pos: usize, subs: &[Val], data_offset: Option<u64>) -> R<(Val, usize)> {
    if pos >= data.len() {
        return Ok((Val::None, pos));
    }
    let token = data[pos] & 0x0F;
    if token == TOK_NORMAL_SUB || token == TOK_OPTIONAL_SUB {
        pos += 1;
        if pos + 3 > data.len() {
            return Err(E::Struct);
        }
        let index = u16_at(data, pos)? as usize;
        pos += 3;
        return Ok((subs.get(index).cloned().unwrap_or(Val::None), pos));
    }
    let mut out: Option<String> = None;
    while pos < data.len() && is_text(data[pos] & 0x0F) {
        match text_token(ch, data, pos, data_offset) {
            Err(E::Struct) => break,
            Err(e) => return Err(e),
            Ok((None, _)) => {
                pos += 2;
                break;
            }
            Ok((Some(t), after)) => {
                pos = after;
                out.get_or_insert_with(String::new).push_str(&t);
            }
        }
    }
    Ok((out.map(Val::s).unwrap_or(Val::None), pos))
}

fn template_instance(ch: &Chunk, data: &[u8], mut pos: usize, depth: u32, data_offset: Option<u64>) -> R<(Option<El>, usize)> {
    pos += 2;
    let _tid = u32_at(data, pos)?;
    pos += 4;
    let def_off = u32_at(data, pos)? as u64;
    pos += 4;
    let cd = ch.d;
    if def_off + 24 > cd.len() as u64 {
        return Ok((None, pos));
    }
    let data_size = u32_at(cd, def_off as usize + 20)? as usize;
    let tdata = slice(cd, def_off as usize + 24, data_size);
    if let Some(d) = data_offset {
        if def_off == d + pos as u64 {
            pos += 24 + data_size;
        }
    }
    if tdata.is_empty() {
        return Ok((None, pos));
    }
    if pos + 4 > data.len() {
        return Ok((None, pos));
    }
    let count = u32_at(data, pos)? as usize;
    pos += 4;
    if count > 4096 {
        return Ok((None, pos));
    }
    let mut desc = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > data.len() {
            return Ok((None, pos));
        }
        let size = u16_at(data, pos)? as usize;
        let vtype = data[pos + 2];
        pos += 4;
        desc.push((size, vtype));
    }
    let mut subs = Vec::with_capacity(count);
    for (size, vtype) in desc {
        let raw = slice(data, pos, size);
        let at = data_offset.map(|d| d + pos as u64);
        pos += size;
        subs.push(value(ch, vtype, raw, at, depth + 1)?);
    }
    let (el, _) = parse_fragment(ch, tdata, 0, &subs, depth + 1, Some(def_off + 24), true)?;
    Ok((el, pos))
}

/// Elements under construction: an arena, so an element can be reached
/// from its parent and from the stack while it is being filled in (Python
/// shares the dict), including elements attached to nothing.
enum Child {
    Node(usize),
    Own(Rc<El>),
}

struct Node {
    name: String,
    attrs: Vec<(String, Val)>,
    children: Vec<Child>,
    text: Option<Val>,
}

/// The finished element `i`, moved out of the arena (each node has at
/// most one parent, so nothing is needed twice).
fn build(arena: &mut [Node], i: usize) -> El {
    let n = std::mem::replace(
        &mut arena[i],
        Node { name: String::new(), attrs: Vec::new(), children: Vec::new(), text: None },
    );
    El {
        name: n.name,
        attrs: n.attrs,
        children: n
            .children
            .into_iter()
            .map(|c| match c {
                Child::Node(j) => Rc::new(build(arena, j)),
                Child::Own(e) => e,
            })
            .collect(),
        text: n.text,
        unsupported: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_fragment(
    ch: &Chunk,
    data: &[u8],
    mut pos: usize,
    subs: &[Val],
    depth: u32,
    data_offset: Option<u64>,
    has_dep: bool,
) -> R<(Option<El>, usize)> {
    if depth > 24 {
        return Ok((None, pos));
    }
    let mut arena: Vec<Node> = Vec::new();
    let mut root: Option<Child> = None;
    let mut stack: Vec<usize> = Vec::new();
    let mut unsupported: BTreeSet<String> = BTreeSet::new();
    let n = data.len();

    while pos < n {
        let token = data[pos];
        let base = token & 0x0F;
        let more = token & 0x40 != 0;
        match base {
            TOK_EOF => {
                pos += 1;
                break;
            }
            TOK_FRAGMENT => {
                pos += 4;
            }
            TOK_OPEN_START => {
                pos += 1;
                if has_dep {
                    pos += 2;
                }
                pos += 4;
                if pos + 4 > n {
                    break;
                }
                let name_off = u32_at(data, pos)? as u64;
                pos += 4;
                if name_off + 8 > ch.d.len() as u64 {
                    unsupported.insert("name offset outside chunk".into());
                    break;
                }
                let name = ch.name_at(name_off)?;
                if let Some(d) = data_offset {
                    if name_off == d + pos as u64 {
                        let n_chars = u16_at(ch.d, name_off as usize + 6)? as usize;
                        pos += 10 + n_chars * 2;
                    }
                }
                if more {
                    pos += 4;
                }
                let idx = arena.len();
                arena.push(Node { name: name.to_string(), attrs: Vec::new(), children: Vec::new(), text: None });
                if let Some(&top) = stack.last() {
                    arena[top].children.push(Child::Node(idx));
                } else if root.is_none() {
                    root = Some(Child::Node(idx));
                }
                stack.push(idx);
            }
            TOK_ATTRIBUTE => {
                pos += 1;
                if pos + 4 > n {
                    break;
                }
                let name_off = u32_at(data, pos)? as u64;
                pos += 4;
                if name_off + 8 > ch.d.len() as u64 {
                    unsupported.insert("attribute name outside chunk".into());
                    break;
                }
                let aname = ch.name_at(name_off)?;
                if let Some(d) = data_offset {
                    if name_off == d + pos as u64 {
                        let n_chars = u16_at(ch.d, name_off as usize + 6)? as usize;
                        pos += 10 + n_chars * 2;
                    }
                }
                let (val, after) = attr_value(ch, data, pos, subs, data_offset)?;
                pos = after;
                if let Some(&top) = stack.last() {
                    let attrs = &mut arena[top].attrs;
                    if let Some(slot) = attrs.iter_mut().find(|(k, _)| **k == *aname) {
                        slot.1 = val;
                    } else {
                        attrs.push((aname.to_string(), val));
                    }
                }
            }
            TOK_CLOSE_START => {
                pos += 1;
            }
            TOK_CLOSE_EMPTY | TOK_END_ELEMENT => {
                pos += 1;
                stack.pop();
            }
            TOK_VALUE | TOK_CHARREF | TOK_ENTITYREF | TOK_CDATA => {
                match text_token(ch, data, pos, data_offset) {
                    Err(E::Struct) => {
                        unsupported.insert("truncated text".into());
                        break;
                    }
                    Err(e) => return Err(e),
                    Ok((None, _)) => {
                        let b = *data.get(pos + 1).ok_or(E::GiveUp)?;
                        unsupported.insert(format!("value type 0x{:02X}", b));
                        break;
                    }
                    Ok((Some(t), after)) => {
                        pos = after;
                        if let Some(&top) = stack.last() {
                            let node = &mut arena[top];
                            let prev = node.text.take().unwrap_or(Val::None);
                            let joined = if !truthy(&prev) {
                                t
                            } else if let Val::Str(s) = prev {
                                let mut s = s.to_string();
                                s.push_str(&t);
                                s
                            } else {
                                return Err(E::GiveUp); // TypeError in Python
                            };
                            node.text = Some(Val::s(joined));
                        }
                    }
                }
            }
            TOK_NORMAL_SUB | TOK_OPTIONAL_SUB => {
                pos += 1;
                if pos + 3 > n {
                    return Err(E::Struct);
                }
                let index = u16_at(data, pos)? as usize;
                pos += 3;
                let val = subs.get(index).cloned().unwrap_or(Val::None);
                if let Some(&top) = stack.last() {
                    let node = &mut arena[top];
                    if let Val::Elem(e) = val {
                        node.children.push(Child::Own(e));
                    } else {
                        // `val if prev is None else "%s%s" % (prev, val or "")`
                        let prev = node.text.take();
                        node.text = Some(match prev {
                            None | Some(Val::None) => val,
                            Some(p) => {
                                let tail = match &val {
                                    Val::None => String::new(),
                                    v => py_str(v)?,
                                };
                                Val::s(py_str(&p)? + &tail)
                            }
                        });
                    }
                }
            }
            TOK_TEMPLATE => {
                let (el, after) = template_instance(ch, data, pos, depth, data_offset)?;
                pos = after;
                if let Some(el) = el {
                    let el = Rc::new(el);
                    if let Some(&top) = stack.last() {
                        arena[top].children.push(Child::Own(el));
                    } else if root.is_none() {
                        root = Some(Child::Own(el));
                    }
                }
            }
            _ => {
                unsupported.insert(format!("token 0x{:02X}", token));
                break;
            }
        }
    }

    let mut out = match root {
        None => return Ok((None, pos)),
        Some(Child::Node(i)) => build(&mut arena, i),
        Some(Child::Own(e)) => Rc::try_unwrap(e).unwrap_or_else(|e| (*e).clone()),
    };
    if !unsupported.is_empty() && out.unsupported.is_none() {
        out.unsupported = Some(unsupported.into_iter().collect());
    }
    Ok((Some(out), pos))
}

// -- flatten --------------------------------------------------------------------------

fn put(out: &mut Vec<(String, Val)>, index: &mut FastMap<String, usize>, key: String, value: Val) -> R<()> {
    // Most records have a few dozen fields: a scan beats hashing them all.
    if out.len() < 48 && index.is_empty() {
        let found = out.iter().position(|(k, _)| *k == key);
        match found {
            None => {
                out.push((key, value));
                if out.len() == 48 {
                    for (i, (k, _)) in out.iter().enumerate() {
                        index.insert(k.clone(), i);
                    }
                }
            }
            Some(i) => {
                if py_eq(&out[i].1, &value)? {
                    return Ok(());
                }
                let mut k = 2;
                loop {
                    let cand = format!("{}#{}", key, k);
                    if !out.iter().any(|(x, _)| *x == cand) {
                        return put(out, index, cand, value);
                    }
                    k += 1;
                }
            }
        }
        return Ok(());
    }
    match index.get(&key) {
        None => {
            index.insert(key.clone(), out.len());
            out.push((key, value));
        }
        Some(&i) => {
            if py_eq(&out[i].1, &value)? {
                return Ok(());
            }
            let mut k = 2;
            loop {
                let cand = format!("{}#{}", key, k);
                if !index.contains_key(&cand) {
                    index.insert(cand.clone(), out.len());
                    out.push((cand, value));
                    break;
                }
                k += 1;
            }
        }
    }
    Ok(())
}

fn join(a: &str, sep: char, b: &str) -> String {
    let mut s = String::with_capacity(a.len() + 1 + b.len());
    s.push_str(a);
    s.push(sep);
    s.push_str(b);
    s
}

fn flatten(el: &El, out: &mut Vec<(String, Val)>, index: &mut FastMap<String, usize>, path: &str) -> R<()> {
    let name = &el.name;
    let here = if path.is_empty() { name.clone() } else { join(path, '/', name) };
    if name == "Data" {
        if let Some((_, v)) = el.attrs.iter().find(|(k, _)| k == "Name") {
            if truthy(v) {
                let key = join(path, '/', &py_str(v)?);
                let text = el.text.clone().unwrap_or(Val::None);
                return put(out, index, key, text);
            }
        }
    }
    for (k, v) in &el.attrs {
        if let Val::Elem(_) = v {
            return Err(E::GiveUp);
        }
        put(out, index, join(&here, '@', k), v.clone())?;
    }
    if let Some(t) = &el.text {
        if !matches!(t, Val::None) {
            put(out, index, here.clone(), t.clone())?;
        }
    }
    for c in &el.children {
        flatten(c, out, index, &here)?;
    }
    Ok(())
}

// -- JSON out ---------------------------------------------------------------------------

pub(crate) fn json_str(out: &mut String, s: &str) {
    out.push('"');
    // Only ASCII needs escaping, so runs between escapes are copied whole.
    let b = s.as_bytes();
    let mut from = 0;
    for (i, &c) in b.iter().enumerate() {
        if c == b'"' || c == b'\\' || c < 0x20 {
            out.push_str(&s[from..i]);
            match c {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                _ => {
                    let _ = write!(out, "\\u{:04x}", c);
                }
            }
            from = i + 1;
        }
    }
    out.push_str(&s[from..]);
    out.push('"');
}

fn json_val(out: &mut String, v: &Val) -> R<()> {
    match v {
        Val::None => out.push_str("null"),
        Val::Str(s) => json_str(out, s),
        Val::Int(i) => {
            let _ = write!(out, "{}", i);
        }
        Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Val::Float(f) => {
            if f.is_nan() {
                out.push_str("NaN");
            } else if f.is_infinite() {
                out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" });
            } else {
                // {:?} is the shortest text that reads back as the same
                // f64; Python's float() of it is that value. A whole number
                // is written with ".0" so it stays a float.
                let s = format!("{:?}", f);
                out.push_str(&s);
            }
        }
        Val::List(l) => {
            out.push('[');
            for (k, x) in l.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                json_val(out, x)?;
            }
            out.push(']');
        }
        Val::Elem(_) => return Err(E::GiveUp),
    }
    Ok(())
}

fn decode_record(ch: &Chunk, rp: usize, size: usize, out: &mut String) {
    let start = out.len();
    let res = (|| -> R<()> {
        let payload = slice(ch.d, rp + 24, size.saturating_sub(28));
        let (el, _) = parse_fragment(ch, payload, 0, &[], 0, Some(rp as u64 + 24), false)?;
        match el {
            None => out.push_str("[null,null,null]"),
            Some(el) => {
                let mut flat = Vec::new();
                let mut index = FastMap::default();
                flatten(&el, &mut flat, &mut index, "")?;
                out.push_str("[{");
                for (k, (key, v)) in flat.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    json_str(out, key);
                    out.push(':');
                    json_val(out, v)?;
                }
                out.push_str("},");
                write_unsupported(out, &el);
                out.push_str(",[");
                for (k, suffix) in SUMMARY_SUFFIXES.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    match flat.iter().find(|(key, _)| key.ends_with(suffix)) {
                        Some((_, v)) => json_val(out, v)?,
                        None => out.push_str("null"),
                    }
                }
                out.push_str("]]");
            }
        }
        Ok(())
    })();
    if res.is_err() {
        out.truncate(start);
        out.push_str("null");
    }
}

/// Mirror of engine/evtx.py SUMMARY_KEYS (the suffixes, same order).
const SUMMARY_SUFFIXES: [&str; 10] = [
    "System/EventID",
    "System/Level",
    "Provider@Name",
    "System/Channel",
    "System/Computer",
    "Security@UserID",
    "TimeCreated@SystemTime",
    "System/Task",
    "System/Opcode",
    "Execution@ProcessID",
];

fn write_unsupported(out: &mut String, el: &El) {
                match &el.unsupported {
                    None => out.push_str("null"),
                    Some(u) => {
                        out.push('[');
                        for (k, s) in u.iter().enumerate() {
                            if k > 0 {
                                out.push(',');
                            }
                            json_str(out, s);
                        }
                        out.push(']');
                    }
                }
}

/// Decode the records at `spans` (pairs of u32: offset in the chunk, size)
/// of one 64 KiB chunk; JSON out as described at the top, in a buffer the
/// caller frees with `strata_free`.
#[no_mangle]
pub unsafe extern "C" fn strata_evtx_decode_chunk(
    chunk: *const u8,
    chunk_len: usize,
    spans: *const u32,
    n_spans: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if chunk.is_null() || out.is_null() || out_len.is_null() || (spans.is_null() && n_spans > 0) {
        return STRATA_ERR_PARAMS;
    }
    let d = std::slice::from_raw_parts(chunk, chunk_len);
    let sp: &[u32] = if n_spans == 0 { &[] } else { std::slice::from_raw_parts(spans, n_spans * 2) };
    let ch = Chunk { d, names: RefCell::new(FastMap::default()) };
    let mut s = String::new();
    if s.try_reserve(n_spans * 2048 + 2).is_err() {
        return STRATA_ERR_OOM;
    }
    s.push('[');
    for k in 0..n_spans {
        if k > 0 {
            s.push(',');
        }
        let (rp, size) = (sp[2 * k] as usize, sp[2 * k + 1] as usize);
        if rp + 24 > d.len() || size < 28 || rp + size > d.len() {
            s.push_str("null");
            continue;
        }
        decode_record(&ch, rp, size, &mut s);
    }
    s.push(']');
    let b = s.into_bytes().into_boxed_slice();
    *out_len = b.len();
    *out = Box::into_raw(b) as *mut u8;
    STRATA_OK
}
