"""Image hash verification, cross-checked: Strata's verify() against
ewfverify (libewf) on good and deliberately damaged images.

For every scenario a fresh copy of a base image set is damaged in a private
temporary directory (nothing is written next to the repository), then three
things look at it:

  * ewfverify (libewf tools; the verdict an examiner would trust), and, when a
    modern libewf Python binding is found, pyewf reading the whole image
    (its MD5 of what it could read, its checksum error count);
  * Strata, through engine.ewf.open_image(): open or refuse, verify() and
    info()["findings"].

A row is a DISAGREEMENT when Strata's verdict is more favourable than the
reference's (a match, or silence, over damaged data), when it condemns what
the reference verifies, or when the hash it computed over what it read
differs from the one the reference computed. Disagreements that are
understood are listed in KNOWN below, each with its reason, so a new one
fails the run (exit 1) and a known one does not. A KNOWN entry that no
longer fires is reported as stale (and also fails, so the list stays honest).

Base images come from ewfacquire (libewf's own writer, MD5+SHA1, compressed
and not, several segments) and from tests/imagebuild_ewf*.py. Without
ewfverify the run is skipped (exit 0).

  python tests/crosscheck_hashverify.py [--only GLOB] [--keep DIR] [-v]

Reference tools:
  ewfverify  apt-get install ewf-tools gives libewf 2014 (E01 only). For Ex01 and a
             current verdict, build libewf >= 2022 (the `libewf-python` sdist on PyPI
             carries ewftools: ./configure --prefix=P --disable-python && make install)
             and set STRATA_EWFTOOLS_DIR=P/bin. Both are run when both exist.
  pyewf      STRATA_PYEWF_PYTHON names a python with `pyewf` (pip install libewf-python);
             optional second opinion on the MD5 of what libewf can read.
  AD1, AFF4  no open-source verifier is installable here; they are checked against
             the known content the builders were given (see docs)."""

import argparse
import collections
import fnmatch
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf as ewf_engine                              # noqa: E402

DESC = 76
SEG_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"


# =========================================================================
# KNOWN disagreements: (scenario id, code) -> reason.  Every entry is a limit
# that cannot be fixed in the reader (see judge() for the codes).  The EWF
# defects the first audit found (segment sets not validated, section and
# table checksums unchecked, zeroed hashes read as "never stored", chunks not
# clamped to their length, verify() hashing bytes read_at() never serves, no
# verdict in verify()) are fixed, so their entries are gone; a KNOWN entry
# that stops firing is reported as stale and fails the run, so the list stays
# honest.
# =========================================================================
KNOWN = {
    ("aff4_flip_uncompressed", "MISMATCH_UNFLAGGED"): "AFF4 stores no per-chunk checksum: only the image hash can notice a damaged stored chunk (format limit, not a Strata bug)",
    ("aff4_map_zeroed", "MISMATCH_UNFLAGGED"): "a map that no longer covers the image reads as the gap pattern (zeros) with no finding (engine/aff4.py:684-705); AFF4 maps are legitimately sparse, so only the stored hash can tell",
}



# -- tool discovery ---------------------------------------------------------------

def find_pyewf_python():
    cands = [os.environ.get("STRATA_PYEWF_PYTHON"), sys.executable,
             "/tmp/venv/bin/python"]
    for py in cands:
        if not py or not os.path.exists(py):
            continue
        try:
            out = subprocess.run([py, "-I", "-c",
                                  "import pyewf;print(pyewf.get_version())"],
                                 capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        if out.returncode == 0:
            return py, out.stdout.strip()
    return None, None


def tool_version(prog):
    try:
        out = subprocess.run([prog, "-V"], capture_output=True, text=True,
                             timeout=30)
        return (out.stdout + out.stderr).strip().splitlines()[0]
    except (OSError, subprocess.SubprocessError, IndexError):
        return "?"


# -- EWF v1 structure helpers (for damaging, not for verifying) -------------------

def read_file(p):
    with open(p, "rb") as fh:
        return bytearray(fh.read())


def write_file(p, data):
    with open(p, "wb") as fh:
        fh.write(bytes(data))


def sections(data):
    """[(type, start, next, size)] of one segment, following the chain."""
    out, off = [], 13
    while 0 < off + DESC <= len(data):
        t = bytes(data[off:off + 16]).split(b"\0")[0].decode("ascii", "replace")
        nxt, size = struct.unpack("<QQ", bytes(data[off + 16:off + 32]))
        out.append((t, off, nxt, size))
        if t in ("done", "next") or nxt <= off:
            break
        off = nxt
    return out


def find_section(data, type_, nth=0):
    hits = [s for s in sections(data) if s[0] == type_]
    return hits[nth] if len(hits) > nth else None


def fix_desc(data, start):
    struct.pack_into("<I", data, start + 72, zlib.adler32(bytes(data[start:start + 72])) & 0xFFFFFFFF)


def table_chunks(data):
    """[(file offset, length, compressed)] for the table of one segment."""
    sec = find_section(data, "table")
    if not sec:
        return []
    ds = sec[1] + DESC
    count, = struct.unpack_from("<I", data, ds)
    base, = struct.unpack_from("<Q", data, ds + 8)
    ents = struct.unpack_from("<%dI" % count, data, ds + 24)
    sect = find_section(data, "sectors")
    end = sect[2] if sect else len(data)
    out = []
    for i, e in enumerate(ents):
        off = base + (e & 0x7FFFFFFF)
        nxt = base + (ents[i + 1] & 0x7FFFFFFF) if i + 1 < count else end
        out.append((off, nxt - off, bool(e & 0x80000000)))
    return out


def seg_files(d, stem):
    return sorted(os.path.join(d, n) for n in os.listdir(d)
                  if n.startswith(stem + ".E") and re.match(r"Ex?[0-9A-Z]{2}$", n.split(".")[-1]))


def seg(d, stem, n):
    """Path of segment n: .E01 (EWF1) or .Ex01 (EWF2), whichever the set uses."""
    for fmt in ("%s.E%02d", "%s.Ex%02d"):
        p = os.path.join(d, fmt % (stem, n))
        if os.path.exists(p) or os.path.exists(os.path.join(d, fmt % (stem, 1))):
            return p
    return os.path.join(d, "%s.E%02d" % (stem, n))


def nth_chunk(d, stem, want_compressed, segno=1, which=1):
    p = seg(d, stem, segno)
    data = read_file(p)
    pool = [c for c in table_chunks(data) if c[2] == want_compressed]
    off, length, _ = pool[min(which, len(pool) - 1)]
    return p, data, off, length


# -- mutations: each takes (dir, stem) ---------------------------------------------

def m_none(d, s):
    pass


def m_flip_compressed(d, s):
    p, data, off, length = nth_chunk(d, s, True)
    data[off + length // 2] ^= 0x40
    write_file(p, data)


def m_flip_compressed_last_bytes(d, s):
    """The zlib Adler-32 trailer of a compressed chunk."""
    p, data, off, length = nth_chunk(d, s, True)
    data[off + length - 1] ^= 0x01
    write_file(p, data)


def m_flip_stored(d, s):
    p, data, off, length = nth_chunk(d, s, False)
    data[off + 100] ^= 0x01
    write_file(p, data)


def m_flip_stored_adler(d, s):
    """Data intact, only the chunk's trailing Adler-32 is wrong."""
    p, data, off, length = nth_chunk(d, s, False)
    data[off + length - 1] ^= 0x01
    write_file(p, data)


def m_zero_stored(d, s):
    p, data, off, length = nth_chunk(d, s, False)
    data[off:off + length] = bytes(length)
    write_file(p, data)


def m_zero_compressed(d, s):
    p, data, off, length = nth_chunk(d, s, True)
    data[off:off + length] = bytes(length)
    write_file(p, data)


def _flip_in_section(d, s, type_, rel, segno=3, fix=False):
    p = seg(d, s, segno)
    data = read_file(p)
    sec = find_section(data, type_)
    data[sec[1] + DESC + rel] ^= 0x01
    write_file(p, data)


def m_flip_hash_md5(d, s):
    _flip_in_section(d, s, "hash", 0)


def m_flip_digest_md5(d, s):
    _flip_in_section(d, s, "digest", 0)


def m_flip_digest_sha1(d, s):
    _flip_in_section(d, s, "digest", 17)


def m_flip_all_stored_md5(d, s):
    _flip_in_section(d, s, "hash", 0)
    _flip_in_section(d, s, "digest", 0)


def _last_segno(d, s):
    return len(seg_files(d, s))


def m_bad_desc_sectors(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "sectors")
    data[sec[1] + 73] ^= 0xFF
    write_file(p, data)


def m_bad_desc_table(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "table")
    data[sec[1] + 73] ^= 0xFF
    write_file(p, data)


def m_bad_desc_hash(d, s):
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    sec = find_section(data, "hash")
    data[sec[1] + 73] ^= 0xFF
    write_file(p, data)


def m_bad_desc_next_pointer(d, s):
    """Next-section pointer of the sectors descriptor points past the file
    (checksum recomputed, so only the chain is broken)."""
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "sectors")
    struct.pack_into("<Q", data, sec[1] + 16, 0x7FFFFFF0)
    fix_desc(data, sec[1])
    write_file(p, data)


def m_bad_volume_crc(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "volume")
    data[sec[1] + DESC + 1000] ^= 0xFF          # padding area; CRC now wrong
    write_file(p, data)


def m_volume_sectors_minus(d, s):
    """Declared sector count reduced by one chunk's worth (CRC left stale)."""
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "volume")
    o = sec[1] + DESC + 16
    n, = struct.unpack_from("<Q", data, o)
    struct.pack_into("<Q", data, o, n - 64)
    write_file(p, data)


def m_volume_sectors_plus(d, s):
    """Declared sector count raised by one chunk's worth (CRC left stale)."""
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "volume")
    o = sec[1] + DESC + 16
    n, = struct.unpack_from("<Q", data, o)
    struct.pack_into("<Q", data, o, n + 64)
    write_file(p, data)


def m_flip_last_chunk(d, s):
    """Flip a byte of the very last chunk of the image (the odd-sized one)."""
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    off, length, _comp = table_chunks(data)[-1]
    data[off + length // 2] ^= 0x40
    write_file(p, data)


def m_table_entry_flip(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "table")
    o = sec[1] + DESC + 24 + 4 * 5               # 6th entry, low byte
    data[o] ^= 0x10
    write_file(p, data)


def m_table_entry_flip_and_fix(d, s):
    """Table entry changed AND the table's Adler-32 recomputed: only the
    table2 copy still says what the chunk offsets were."""
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "table")
    ds = sec[1] + DESC
    count, = struct.unpack_from("<I", data, ds)
    o = ds + 24 + 4 * 5
    data[o] ^= 0x10
    ent = bytes(data[ds + 24:ds + 24 + 4 * count])
    struct.pack_into("<I", data, ds + 24 + 4 * count, zlib.adler32(ent) & 0xFFFFFFFF)
    write_file(p, data)


def m_table2_entry_flip(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "table2")
    data[sec[1] + DESC + 24 + 4 * 5] ^= 0x10
    write_file(p, data)


def m_table_zero_both(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    for t in ("table", "table2"):
        sec = find_section(data, t)
        ds = sec[1] + DESC
        count, = struct.unpack_from("<I", data, ds)
        data[ds + 24:ds + 24 + 4 * count] = bytes(4 * count)
    write_file(p, data)


def m_table_count_minus(d, s):
    """Entry count in both tables reduced by one, header Adler recomputed."""
    p = seg(d, s, 1)
    data = read_file(p)
    for t in ("table", "table2"):
        sec = find_section(data, t)
        ds = sec[1] + DESC
        count, = struct.unpack_from("<I", data, ds)
        struct.pack_into("<I", data, ds, count - 1)
        struct.pack_into("<I", data, ds + 20, zlib.adler32(bytes(data[ds:ds + 20])) & 0xFFFFFFFF)
    write_file(p, data)


def m_swap_two_chunk_entries(d, s):
    """Swap two table entries (in table and table2, Adler-32s fixed): the
    image is structurally perfect but the chunks are in the wrong order."""
    p = seg(d, s, 1)
    data = read_file(p)
    for t in ("table", "table2"):
        sec = find_section(data, t)
        ds = sec[1] + DESC
        count, = struct.unpack_from("<I", data, ds)
        a, b = ds + 24 + 4 * 2, ds + 24 + 4 * 3
        ea, eb = data[a:a + 4], data[b:b + 4]
        data[a:a + 4], data[b:b + 4] = eb, ea
        ent = bytes(data[ds + 24:ds + 24 + 4 * count])
        struct.pack_into("<I", data, ds + 24 + 4 * count, zlib.adler32(ent) & 0xFFFFFFFF)
    write_file(p, data)


def m_truncate_last_half(d, s):
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    write_file(p, data[:len(data) // 2])


def m_truncate_last_before_hash(d, s):
    """Cut exactly where the digest/hash sections start: all chunk data and
    tables survive, the stored hashes and the done section do not."""
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    sec = find_section(data, "digest") or find_section(data, "hash")
    write_file(p, data[:sec[1]])


def m_truncate_last_in_hash(d, s):
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    sec = find_section(data, "hash")
    write_file(p, data[:sec[1] + DESC + 8])


def m_truncate_first_in_sectors(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "sectors")
    write_file(p, data[:(sec[1] + sec[2]) // 2])


def m_delete_middle(d, s):
    os.unlink(seg(d, s, 2))


def m_delete_last(d, s):
    os.unlink(seg(d, s, _last_segno(d, s)))


def m_delete_first(d, s):
    os.unlink(seg(d, s, 1))


def m_swap_segments(d, s):
    a, b, t = seg(d, s, 2), seg(d, s, 3), seg(d, s, 2) + ".tmp"
    os.rename(a, t)
    os.rename(b, a)
    os.rename(t, b)


def m_append_junk(d, s):
    p = seg(d, s, _last_segno(d, s))
    with open(p, "ab") as fh:
        fh.write(b"JUNK" * 4096)


def m_append_junk_first(d, s):
    p = seg(d, s, 1)
    with open(p, "ab") as fh:
        fh.write(b"JUNK" * 4096)


def _retype(d, s, from_type, to_type):
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    sec = find_section(data, from_type)
    data[sec[1]:sec[1] + 16] = to_type.encode().ljust(16, b"\0")
    fix_desc(data, sec[1])
    write_file(p, data)


def m_no_stored_hash(d, s):
    _retype(d, s, "digest", "xdigest")
    _retype(d, s, "hash", "xhash2")


def m_no_hash_only_digest(d, s):
    _retype(d, s, "hash", "xhash2")


def m_no_digest_only_hash(d, s):
    _retype(d, s, "digest", "xdigest")


def m_hash_section_zeroed(d, s):
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    for t in ("digest", "hash"):
        sec = find_section(data, t)
        data[sec[1] + DESC:sec[1] + DESC + 36] = bytes(36)
    write_file(p, data)


def m_header_flip(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find_section(data, "header")
    data[sec[1] + DESC + 10] ^= 0x20
    write_file(p, data)


def m_bad_signature_seg2(d, s):
    p = seg(d, s, 2)
    data = read_file(p)
    data[0] ^= 0xFF
    write_file(p, data)


def m_segnum_wrong(d, s):
    """Segment 2 claims to be segment 7 (the file name is untouched)."""
    p = seg(d, s, 2)
    data = read_file(p)
    struct.pack_into("<H", data, 9, 7)
    write_file(p, data)


def m_duplicate_segment(d, s):
    """E03 replaced by a copy of E02."""
    shutil.copyfile(seg(d, s, 2), seg(d, s, 3))


def m_rename_gap(d, s):
    """E02 renamed to E03 and E03 to E04: a gap where E02 should be."""
    n = _last_segno(d, s)
    for i in range(n, 1, -1):
        os.rename(seg(d, s, i), seg(d, s, i + 1))


def m_stale_hash_other_image(d, s):
    """Both stored hashes replaced by the hash of an unrelated image, with
    valid checksums: an examiner swapping in a wrong acquisition record."""
    p = seg(d, s, _last_segno(d, s))
    data = read_file(p)
    md5 = hashlib.md5(b"another image").digest()
    sha1 = hashlib.sha1(b"another image").digest()
    for t, body in (("digest", md5 + sha1), ("hash", md5)):
        sec = find_section(data, t)
        o = sec[1] + DESC
        data[o:o + len(body)] = body
        _fix_body_adler(data, sec)
    write_file(p, data)


def _fix_body_adler(data, sec):
    """libewf bodies end in their own Adler-32 over everything before it."""
    o, size = sec[1] + DESC, sec[3] - DESC
    struct.pack_into("<I", data, o + size - 4,
                     zlib.adler32(bytes(data[o:o + size - 4])) & 0xFFFFFFFF)


# -- EWF v2 (Ex01) structure helpers and mutations -------------------------------------

D2 = 64
T2_DEVICE, T2_CASE, T2_SECTORS, T2_TABLE, T2_MD5, T2_SHA1, T2_NEXT, T2_DONE = 1, 2, 3, 4, 8, 9, 13, 15


def sections2(data):
    """[dict(type, desc, dstart, dsize)] in file order; descriptors sit AFTER
    their data and chain backwards from the end of the file."""
    out, pos = [], len(data) - D2
    while pos >= 32 and len(out) < 10000:
        t, _fl, prev, dsize = struct.unpack_from("<IIQQ", bytes(data[pos:pos + 24]))
        out.append({"type": t, "desc": pos, "dstart": pos - dsize, "dsize": dsize})
        if prev == 0 or prev >= pos:
            break
        pos = prev
    return list(reversed(out))


def find2(data, type_, nth=0):
    hits = [x for x in sections2(data) if x["type"] == type_]
    return hits[nth] if len(hits) > nth else None


def fix_desc2(data, desc):
    struct.pack_into("<I", data, desc + 60, zlib.adler32(bytes(data[desc:desc + 60])) & 0xFFFFFFFF)


def table_chunks2(data):
    t = find2(data, T2_TABLE)
    count, = struct.unpack_from("<I", data, t["dstart"] + 8)
    return [struct.unpack_from("<QII", data, t["dstart"] + 32 + 16 * i) for i in range(count)]


def nth_chunk2(d, s, flag_mask, segno=1, which=1, absent=0):
    p = seg(d, s, segno)
    data = read_file(p)
    pool = [c for c in table_chunks2(data) if (c[2] & flag_mask) and not (c[2] & absent)]
    off, size, _ = pool[min(which, len(pool) - 1)]
    return p, data, off, size


def m2_flip_compressed(d, s):
    p, data, off, size = nth_chunk2(d, s, 1, absent=4)
    data[off + size // 2] ^= 0x40
    write_file(p, data)


def m2_flip_stored(d, s):
    p, data, off, size = nth_chunk2(d, s, 2, absent=1)
    data[off + 100] ^= 0x01
    write_file(p, data)


def m2_flip_stored_adler(d, s):
    p, data, off, size = nth_chunk2(d, s, 2, absent=1)
    data[off + size - 1] ^= 0x01
    write_file(p, data)


def m2_zero_stored(d, s):
    p, data, off, size = nth_chunk2(d, s, 2, absent=1)
    data[off:off + size] = bytes(size)
    write_file(p, data)


def m2_zero_compressed(d, s):
    p, data, off, size = nth_chunk2(d, s, 1, absent=4)
    data[off:off + size] = bytes(size)
    write_file(p, data)


def _last2(d, s):
    return len(seg_files(d, s))


def _hash_sec2(d, s, type_):
    p = seg(d, s, _last2(d, s))
    data = read_file(p)
    return p, data, find2(data, type_)


def m2_flip_md5(d, s):
    p, data, sec = _hash_sec2(d, s, T2_MD5)
    data[sec["dstart"]] ^= 0x01
    write_file(p, data)


def m2_flip_sha1(d, s):
    p, data, sec = _hash_sec2(d, s, T2_SHA1)
    data[sec["dstart"]] ^= 0x01
    write_file(p, data)


def m2_flip_both(d, s):
    m2_flip_md5(d, s)
    m2_flip_sha1(d, s)


def m2_stale_hashes(d, s):
    """Both stored hashes replaced by another image's, hash-section Adler-32 valid."""
    p = seg(d, s, _last2(d, s))
    data = read_file(p)
    for t, h in ((T2_MD5, hashlib.md5(b"another image").digest()),
                 (T2_SHA1, hashlib.sha1(b"another image").digest())):
        sec = find2(data, t)
        o = sec["dstart"]
        data[o:o + len(h)] = h
        struct.pack_into("<I", data, o + len(h), zlib.adler32(h) & 0xFFFFFFFF)
    write_file(p, data)


def _bad_desc2(d, s, type_, segno=1):
    p = seg(d, s, segno)
    data = read_file(p)
    sec = find2(data, type_)
    data[sec["desc"] + 61] ^= 0xFF
    write_file(p, data)


def m2_bad_desc_sectors(d, s):
    _bad_desc2(d, s, T2_SECTORS)


def m2_bad_desc_table(d, s):
    _bad_desc2(d, s, T2_TABLE)


def m2_bad_desc_md5(d, s):
    _bad_desc2(d, s, T2_MD5, _last2(d, s))


def m2_table_entry_flip(d, s):
    """Offset of the 6th chunk altered; the table's Adler-32 left stale."""
    p = seg(d, s, 1)
    data = read_file(p)
    t = find2(data, T2_TABLE)
    data[t["dstart"] + 32 + 16 * 5] ^= 0x10
    write_file(p, data)


def m2_table_entry_flip_fixed(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    t = find2(data, T2_TABLE)
    count, = struct.unpack_from("<I", data, t["dstart"] + 8)
    data[t["dstart"] + 32 + 16 * 5] ^= 0x10
    body = bytes(data[t["dstart"] + 32:t["dstart"] + 32 + 16 * count])
    struct.pack_into("<I", data, t["dstart"] + 32 + 16 * count, zlib.adler32(body) & 0xFFFFFFFF)
    write_file(p, data)


def m2_table_flags_flip(d, s):
    """A stored chunk's entry flipped to say 'compressed' (flags 2 -> 1)."""
    p = seg(d, s, 1)
    data = read_file(p)
    t = find2(data, T2_TABLE)
    chunks = table_chunks2(data)
    i = next(k for k, c in enumerate(chunks) if c[2] & 2 and not c[2] & 1)
    struct.pack_into("<I", data, t["dstart"] + 32 + 16 * i + 12, 1)
    count = len(chunks)
    body = bytes(data[t["dstart"] + 32:t["dstart"] + 32 + 16 * count])
    struct.pack_into("<I", data, t["dstart"] + 32 + 16 * count, zlib.adler32(body) & 0xFFFFFFFF)
    write_file(p, data)


def m2_truncate_last_half(d, s):
    p = seg(d, s, _last2(d, s))
    data = read_file(p)
    write_file(p, data[:len(data) // 2])


def m2_truncate_before_hash(d, s):
    """Cut exactly where the stored-hash sections begin."""
    p = seg(d, s, _last2(d, s))
    data = read_file(p)
    sec = find2(data, T2_MD5) or find2(data, T2_SHA1)
    write_file(p, data[:sec["dstart"]])


def m2_truncate_first_in_sectors(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    sec = find2(data, T2_SECTORS)
    write_file(p, data[:(sec["dstart"] + sec["desc"]) // 2])


def m2_append_junk_last(d, s):
    with open(seg(d, s, _last2(d, s)), "ab") as fh:
        fh.write(b"JUNK" * 4096)


def m2_retype_hashes(d, s):
    p = seg(d, s, _last2(d, s))
    data = read_file(p)
    for t in (T2_MD5, T2_SHA1):
        sec = find2(data, t)
        struct.pack_into("<I", data, sec["desc"], 0x77)
        fix_desc2(data, sec["desc"])
    write_file(p, data)


def m2_zero_hashes(d, s):
    p = seg(d, s, _last2(d, s))
    data = read_file(p)
    for t in (T2_MD5, T2_SHA1):
        sec = find2(data, t)
        data[sec["dstart"]:sec["dstart"] + sec["dsize"]] = bytes(sec["dsize"])
    write_file(p, data)


def m2_segnum_wrong(d, s):
    p = seg(d, s, 2)
    data = read_file(p)
    struct.pack_into("<I", data, 12, 7)
    write_file(p, data)


def m2_other_set_id(d, s):
    """Segment 2 carries a different segment-set GUID (a segment of another
    acquisition dropped into this set)."""
    p = seg(d, s, 2)
    data = read_file(p)
    data[16:32] = bytes(range(16))
    write_file(p, data)


def m2_rename_gap(d, s):
    n = _last2(d, s)
    for i in range(n, 1, -1):
        os.rename(seg(d, s, i), seg(d, s, i + 1))


def m2_flip_last_chunk(d, s):
    p = seg(d, s, 1)
    data = read_file(p)
    off, size, _fl = table_chunks2(data)[-1]
    data[off + size // 2] ^= 0x40
    write_file(p, data)


EX2_SCENARIOS = [
    ("ex_short_tail_good", "ex_builder_odd", m_none, "builder, last chunk 3 of 4 sectors"),
    ("ex_short_tail_flip_last_chunk", "ex_builder_odd", m2_flip_last_chunk, "damage the short last chunk"),
    ("ex_good_comp", "ex_comp", m_none, "ewfacquire 2026 -f encase7-v2, compressed, 3 segments"),
    ("ex_good_nocomp", "ex_nocomp", m_none, "ewfacquire -f encase7-v2, uncompressed"),
    ("ex_good_builder", "ex_builder", m_none, "tests/imagebuild_ewf2.py, MD5+SHA1"),
    ("ex_flip_compressed_chunk", "ex_comp", m2_flip_compressed, "flip a byte inside a compressed chunk"),
    ("ex_flip_stored_chunk", "ex_nocomp", m2_flip_stored, "flip a byte inside a stored chunk"),
    ("ex_flip_stored_adler_only", "ex_nocomp", m2_flip_stored_adler, "only a stored chunk's Adler-32 wrong"),
    ("ex_zero_stored_chunk", "ex_nocomp", m2_zero_stored, "zero a stored chunk"),
    ("ex_zero_compressed_chunk", "ex_comp", m2_zero_compressed, "zero a compressed chunk"),
    ("ex_flip_md5", "ex_comp", m2_flip_md5, "flip a byte of the stored MD5 (section Adler-32 stale)"),
    ("ex_flip_sha1", "ex_comp", m2_flip_sha1, "flip a byte of the stored SHA1 (section Adler-32 stale)"),
    ("ex_flip_both_hashes", "ex_comp", m2_flip_both, "flip both stored hashes"),
    ("ex_stale_hashes", "ex_comp", m2_stale_hashes, "stored hashes replaced, checksums valid"),
    ("ex_bad_desc_sectors", "ex_comp", m2_bad_desc_sectors, "section descriptor Adler-32 wrong on 'sectors'"),
    ("ex_bad_desc_table", "ex_comp", m2_bad_desc_table, "section descriptor Adler-32 wrong on 'table'"),
    ("ex_bad_desc_md5", "ex_comp", m2_bad_desc_md5, "section descriptor Adler-32 wrong on MD5 section"),
    ("ex_table_entry_flip", "ex_comp", m2_table_entry_flip, "table entry flipped, Adler-32 stale"),
    ("ex_table_entry_flip_fixed", "ex_comp", m2_table_entry_flip_fixed, "table entry flipped, Adler-32 fixed"),
    ("ex_table_flags_flip", "ex_comp", m2_table_flags_flip, "a stored chunk's table flags changed to compressed"),
    ("ex_truncate_last_half", "ex_comp", m2_truncate_last_half, "last segment cut to half"),
    ("ex_truncate_before_hash", "ex_comp", m2_truncate_before_hash, "last segment cut where MD5/SHA1 sections begin"),
    ("ex_truncate_first_in_sectors", "ex_comp", m2_truncate_first_in_sectors, "FIRST segment cut inside its sectors"),
    ("ex_delete_middle", "ex_comp", m_delete_middle, "Ex02 deleted from Ex01..Ex03"),
    ("ex_delete_last", "ex_comp", m_delete_last, "Ex03 (with hashes) deleted"),
    ("ex_delete_first", "ex_comp", m_delete_first, "Ex01 deleted; open Ex02"),
    ("ex_swap_segments", "ex_comp", m_swap_segments, "Ex02 and Ex03 contents swapped"),
    ("ex_rename_gap", "ex_comp", m2_rename_gap, "Ex02->Ex03, Ex03->Ex04: gap at Ex02"),
    ("ex_duplicate_segment", "ex_comp", m_duplicate_segment, "Ex03 replaced with a copy of Ex02"),
    ("ex_segnum_wrong", "ex_comp", m2_segnum_wrong, "Ex02's header says segment 7"),
    ("ex_other_set_id", "ex_comp", m2_other_set_id, "Ex02 carries another acquisition's segment-set GUID"),
    ("ex_append_junk_last", "ex_comp", m2_append_junk_last, "junk after 'done' of last segment"),
    ("ex_no_stored_hash", "ex_comp", m2_retype_hashes, "MD5/SHA1 sections retyped to an unknown type"),
    ("ex_stored_hash_zeroed", "ex_comp", m2_zero_hashes, "MD5/SHA1 section bodies all zero"),
]


# (format, sectors per chunk) of the incompressible-data bases
RANDOM_FORMATS = [(fmt, spc) for fmt in ("smart", "ewf") for spc in (64, 128, 1024)]


# -- scenario table --------------------------------------------------------------------

# id, base set, mutation, one-line description
SCENARIOS = [
    ("good_comp", "comp", m_none, "ewfacquire, compressed, 3 segments, MD5+SHA1"),
    ("good_nocomp", "nocomp", m_none, "ewfacquire, uncompressed, 3 segments"),
    ("good_builder", "builder", m_none, "tests/imagebuild_ewf.py, 3 segments"),
    ("pub_dfvfs_ext2", "pub_ext2", m_none, "public dfVFS test_data/ext2.E01 (sha256 pinned), 1 segment"),
    ("good_fmt_fast", "fmt_fast", m_none, "ewfacquire -f ewfx -c fast, 1 segment"),
    ("good_fmt_emptyblock", "fmt_emptyblock", m_none, "ewfacquire -f encase5 -c empty-block"),
    ("good_fmt_ftk", "fmt_ftk", m_none, "ewfacquire -f ftk, uncompressed"),
    ("good_fmt_smart", "fmt_smart", m_none, "ewfacquire -f smart (.s01), compressed"),
    ("good_fmt_encase2", "fmt_encase2", m_none, "ewfacquire -f encase2"),
] + [
    ("good_random_%s_%d" % (fmt, spc), "rnd_%s_%d" % (fmt, spc), m_none,
     "ewfacquire -f %s -b %d, incompressible random data, 4 MiB in 1M segments" % (fmt, spc))
    for fmt, spc in RANDOM_FORMATS
] + [
    ("good_odd_size_source", "odd_size", m_none,
     "ewfacquire of a 1 MiB - 412 byte source (not a whole sector); stored hash covers every byte"),
] + [
    ("short_tail_good", "builder_odd", m_none, "builder, 243 sectors: last chunk is 3 of 4 sectors"),
    ("short_tail_flip_last_chunk", "builder_odd", m_flip_last_chunk, "damage the (compressed) short last chunk"),
    ("flip_compressed_chunk", "comp", m_flip_compressed, "flip a byte inside a compressed chunk"),
    ("flip_compressed_trailer", "comp", m_flip_compressed_last_bytes, "flip last byte (zlib Adler-32) of a compressed chunk"),
    ("flip_stored_chunk", "nocomp", m_flip_stored, "flip a byte inside an uncompressed chunk"),
    ("flip_stored_chunk_builder", "builder", m_flip_stored, "same, builder image (odd chunks stored)"),
    ("flip_stored_adler_only", "nocomp", m_flip_stored_adler, "only the Adler-32 of a stored chunk is wrong; data intact"),
    ("zero_stored_chunk", "nocomp", m_zero_stored, "zero an uncompressed chunk incl. its checksum"),
    ("zero_compressed_chunk", "comp", m_zero_compressed, "zero a compressed chunk's bytes"),
    ("flip_hash_md5", "comp", m_flip_hash_md5, "flip a byte of the MD5 in the 'hash' section (digest intact)"),
    ("flip_digest_md5", "comp", m_flip_digest_md5, "flip a byte of the MD5 in the 'digest' section (hash intact)"),
    ("flip_digest_sha1", "comp", m_flip_digest_sha1, "flip a byte of the SHA1 in 'digest'"),
    ("flip_all_stored_md5", "comp", m_flip_all_stored_md5, "flip MD5 in both hash and digest"),
    ("stale_hash_other_image", "comp", m_stale_hash_other_image, "stored hashes replaced, checksums valid"),
    ("bad_desc_sectors", "comp", m_bad_desc_sectors, "section descriptor CRC wrong on 'sectors'"),
    ("bad_desc_table", "comp", m_bad_desc_table, "section descriptor CRC wrong on 'table'"),
    ("bad_desc_hash", "comp", m_bad_desc_hash, "section descriptor CRC wrong on 'hash'"),
    ("bad_next_pointer", "comp", m_bad_desc_next_pointer, "next-section pointer of 'sectors' points past EOF"),
    ("bad_volume_crc", "comp", m_bad_volume_crc, "volume section body CRC wrong"),
    ("volume_sectors_minus", "comp", m_volume_sectors_minus, "volume declares 64 sectors fewer"),
    ("volume_sectors_plus", "comp", m_volume_sectors_plus, "volume declares 64 sectors more"),
    ("table_entry_flip", "comp", m_table_entry_flip, "table entry flipped, table2 intact, CRC stale"),
    ("table_entry_flip_fixed_crc", "comp", m_table_entry_flip_and_fix, "table entry flipped, table CRC fixed, table2 intact"),
    ("table2_entry_flip", "comp", m_table2_entry_flip, "table2 backup damaged, table intact"),
    ("table_both_zero", "comp", m_table_zero_both, "table and table2 entries zeroed"),
    ("table_count_minus", "comp", m_table_count_minus, "entry count -1 in table and table2, CRC fixed"),
    ("swap_chunk_entries", "comp", m_swap_two_chunk_entries, "two chunk table entries swapped (both tables, CRCs valid)"),
    ("truncate_last_half", "comp", m_truncate_last_half, "last segment cut to half"),
    ("truncate_before_hash", "comp", m_truncate_last_before_hash, "last segment cut where digest/hash begin"),
    ("truncate_in_hash", "comp", m_truncate_last_in_hash, "last segment cut inside the hash section"),
    ("truncate_first_in_sectors", "comp", m_truncate_first_in_sectors, "FIRST segment cut inside its sectors"),
    ("delete_middle", "comp", m_delete_middle, "E02 deleted from E01..E03"),
    ("delete_last", "comp", m_delete_last, "E03 (with hashes) deleted"),
    ("delete_first", "comp", m_delete_first, "E01 deleted; open E02"),
    ("delete_middle_nocomp", "nocomp", m_delete_middle, "E02 deleted from uncompressed set"),
    ("swap_segments", "comp", m_swap_segments, "E02 and E03 contents swapped"),
    ("rename_gap", "comp", m_rename_gap, "E02->E03, E03->E04: gap at E02"),
    ("duplicate_segment", "comp", m_duplicate_segment, "E03 replaced with a copy of E02"),
    ("segnum_wrong", "comp", m_segnum_wrong, "E02's header says segment 7"),
    ("bad_signature_seg2", "comp", m_bad_signature_seg2, "E02 file signature destroyed"),
    ("append_junk_last", "comp", m_append_junk, "junk after 'done' of last segment"),
    ("append_junk_first", "comp", m_append_junk_first, "junk after 'next' of first segment"),
    ("no_stored_hash", "comp", m_no_stored_hash, "digest and hash sections renamed away"),
    ("no_hash_only_digest", "comp", m_no_hash_only_digest, "only 'hash' section removed"),
    ("no_digest_only_hash", "comp", m_no_digest_only_hash, "only 'digest' section removed"),
    ("stored_hash_zeroed", "comp", m_hash_section_zeroed, "hash and digest bodies all zero"),
    ("header_flip", "comp", m_header_flip, "byte flipped in compressed header section"),
]


# -- raw / split raw ---------------------------------------------------------------

def mr_none(d, s):
    pass


def mr_delete_middle(d, s):
    os.unlink(os.path.join(d, sorted(n for n in os.listdir(d))[1]))


def mr_delete_first(d, s):
    os.unlink(os.path.join(d, sorted(os.listdir(d))[0]))


def mr_truncate_middle(d, s):
    p = os.path.join(d, sorted(os.listdir(d))[1])
    with open(p, "r+b") as fh:
        fh.truncate(os.path.getsize(p) - 4096)


def mr_truncate_last(d, s):
    p = os.path.join(d, sorted(os.listdir(d))[-1])
    with open(p, "r+b") as fh:
        fh.truncate(os.path.getsize(p) - 4096)


def mr_flip(d, s):
    p = os.path.join(d, sorted(os.listdir(d))[1])
    data = read_file(p)
    data[1000] ^= 1
    write_file(p, data)


def mr_extra_piece(d, s):
    names = sorted(os.listdir(d))
    last = names[-1]
    stem, ext = last.rsplit(".", 1)
    nxt = "%s.%0*d" % (stem, len(ext), int(ext) + 1)
    write_file(os.path.join(d, nxt), b"x" * 1000)


def mr_swap(d, s):
    names = sorted(os.listdir(d))
    a, b, t = (os.path.join(d, n) for n in (names[0], names[1], "tmp"))
    os.rename(a, t)
    os.rename(b, a)
    os.rename(t, b)


RAW_SCENARIOS = [
    # id, layout (single / ftk / alpha / guymager), mutation, description
    ("raw_single", "single", mr_none, "one raw file"),
    ("raw_split_ftk", "ftk", mr_none, "split raw .001 .. .003"),
    ("raw_split_alpha", "alpha", mr_none, "split raw .aa .. .ac (GNU split)"),
    ("raw_split_guymager", "guymager", mr_none, "split raw .0000 .. .0002"),
    ("raw_split_missing_middle", "ftk", mr_delete_middle, ".002 deleted"),
    ("raw_split_missing_first", "ftk", mr_delete_first, ".001 deleted (open .002)"),
    ("raw_split_short_middle", "ftk", mr_truncate_middle, ".002 4 KiB short"),
    ("raw_split_short_last", "ftk", mr_truncate_last, "last piece 4 KiB short"),
    ("raw_split_flip", "ftk", mr_flip, "byte flipped inside .002"),
    ("raw_split_extra_piece", "ftk", mr_extra_piece, "1000-byte piece after the last"),
    ("raw_split_swapped", "ftk", mr_swap, ".001 and .002 swapped"),
]


def make_raw_set(root, raw, layout):
    d = os.path.join(root, "rawset_" + layout)
    os.makedirs(d, exist_ok=True)
    if layout == "single":
        shutil.copyfile(raw, os.path.join(d, "disk.dd"))
        return d
    opts = {"ftk": ["-d", "-a", "3", "--numeric-suffixes=1"], "alpha": [],
            "guymager": ["-d", "-a", "4"]}[layout]
    subprocess.run(["split", "-b", "3000000"] + opts + [raw, os.path.join(d, "disk.")],
                   check=True)
    return d


def run_raw_scenario(root, raw, sid, layout, mut, desc, truth):
    work = os.path.join(root, "w_" + sid)
    shutil.copytree(make_raw_set(root, raw, layout), work)
    mut(work, None)
    names = sorted(os.listdir(work))
    first = os.path.join(work, names[0] if sid != "raw_split_missing_first" else names[0])
    # the hash an examiner gets from md5sum/sha1sum over everything present
    cat_md5, cat_sha1 = hashlib.md5(), hashlib.sha1()
    for n in names:
        with open(os.path.join(work, n), "rb") as fh:
            blob = fh.read()
        cat_md5.update(blob)
        cat_sha1.update(blob)
    st = run_strata(first)
    v = st.get("verify") or {}
    findings = st.get("findings") or []
    codes = []
    if v:
        if (v["computed_md5"], v["computed_sha1"]) != (cat_md5.hexdigest(), cat_sha1.hexdigest()) and not findings:
            codes.append("RAW_HASH_DIFFERS")
    rec = {"id": sid, "desc": desc, "files": names, "ref": {"verdict": "md5sum"},
           "pyewf": None, "strata": st, "codes": codes,
           "ref_md5": cat_md5.hexdigest(), "ref_sha1": cat_sha1.hexdigest()}
    row = (sid, "md5sum", cat_md5.hexdigest()[:8], "computed" + ("+F%d" % len(findings) if findings else ""),
           (v.get("computed_md5") or "-")[:8], ",".join(codes) or "-", "")
    return rec, row


# -- AD1 -----------------------------------------------------------------------------------

def _ad1_objects(build):
    return [(path, build.CONTENT[path]) for path in build.CONTENT]


def _ad1_on_chunk(path, n, fn):
    def mutate(p, i, comp):
        return fn(comp) if (p, i) == (path, n) else comp
    return mutate


def _ad1_valid_zlib_wrong(comp):
    return zlib.compress(b"X" * 4096, 6)


def ad1_specs():
    import imagebuild_ad1 as b
    big = "Documents/big.bin"
    return b, [
        ("ad1_good", None, None, "builder image, per-file MD5+SHA1 in metadata"),
        ("ad1_flip_chunk", _ad1_on_chunk(big, 1, lambda c: c[:len(c) // 2] + bytes([c[len(c) // 2] ^ 0x40]) + c[len(c) // 2 + 1:]), None, "flip a byte inside a compressed chunk of big.bin"),
        ("ad1_valid_zlib_wrong_data", _ad1_on_chunk(big, 1, _ad1_valid_zlib_wrong), None, "chunk replaced by a valid zlib stream of other bytes"),
        ("ad1_zero_chunk", _ad1_on_chunk(big, 1, lambda c: bytes(len(c))), None, "chunk bytes zeroed"),
        ("ad1_empty_chunk", _ad1_on_chunk(big, 1, lambda c: b""), None, "chunk stored with zero length"),
        ("ad1_truncated_chunk", _ad1_on_chunk(big, 2, lambda c: c[:len(c) // 2]), None, "last chunk cut short"),
        ("ad1_flip_stored_md5", None, "md5", "stored MD5 of big.bin altered in metadata (data intact)"),
        ("ad1_flip_stored_sha1", None, "sha1", "stored SHA1 of big.bin altered in metadata (data intact)"),
        ("ad1_truncate_file", None, "truncate", "container truncated inside the big.bin chunks"),
    ]


def run_ad1_scenario(root, spec):
    import imagebuild_ad1 as b
    sid, mutator, special, desc = spec
    data, layout = b.build_ad1(mutator)
    data = bytearray(data)
    if special in ("md5", "sha1"):
        digest = hashlib.new(special, b.CONTENT["Documents/big.bin"]).hexdigest().encode()
        at = bytes(data).find(digest)
        data[at] = ord("0") if data[at] != ord("0") else ord("1")
    elif special == "truncate":
        data = data[:b.SEGMENT_HEADER + layout["Documents/big.bin"] - 3000]
    work = os.path.join(root, "w_" + sid)
    os.makedirs(work)
    path = os.path.join(work, "case.ad1")
    write_file(path, data)
    out = {"opened": False}
    codes, per = [], {}
    try:
        img = ewf_engine.open_image(path)
    except Exception as exc:                                      # noqa: BLE001
        out["refused"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        rec = {"id": sid, "desc": desc, "ref": {"verdict": "known-content"}, "strata": out, "codes": [],
               "pyewf": None, "files": [os.path.basename(path)]}
        return rec, (sid, "known", "-", "REFUSED", "-", "-", "")
    out["opened"] = True
    ad = img.image
    wrong = []
    for name, truth in _ad1_objects(b):
        if not truth:
            continue
        o = ad.object(layout[name])
        before = len(ad.findings)
        try:
            v = ad.verify(o)
            content = ad.read_object(o)
        except Exception as exc:                                  # noqa: BLE001
            per[name] = {"error": "%s: %s" % (type(exc).__name__, exc)}
            continue
        new = len(ad.findings) - before
        intact = content == truth
        per[name] = {"verify": v, "content_intact": intact, "new_findings": new}
        ok = bool(v and v.get("md5_ok") and v.get("sha1_ok"))
        if ok and not intact:
            codes.append("FALSE_MATCH")
        if not intact:
            wrong.append(name)
            if v is None:
                codes.append("SILENT")
            elif not (v["md5_ok"] is False or v["sha1_ok"] is False) and not new:
                codes.append("SILENT")
        if intact and v and (v["md5_ok"] is False or v["sha1_ok"] is False) and special is None:
            codes.append("FALSE_ALARM")
    out["per_object"] = per
    out["findings"] = list(img.findings)
    whole = img.verify()
    out["verify"] = whole
    out["container_md5_ok"] = whole["computed_md5"] == hashlib.md5(bytes(data)).hexdigest()
    if not out["container_md5_ok"]:
        codes.append("HASH_DIFFERS")
    img.close()
    big = per.get("Documents/big.bin", {}).get("verify") or {}
    label = ("md5_ok=%s sha1_ok=%s" % (big.get("md5_ok"), big.get("sha1_ok"))) if big else "no-verify"
    rec = {"id": sid, "desc": desc, "ref": {"verdict": "known-content"}, "strata": out, "codes": codes,
           "pyewf": None, "files": [os.path.basename(path)]}
    if per.get("Documents/big.bin", {}).get("new_findings"):
        label += "+F"
    return rec, (sid, "known", "-", label, "-", ",".join(sorted(set(codes))) or "-", "")


# -- AFF4 ----------------------------------------------------------------------------------

def aff4_content():
    return bytes((i * 7 + (i >> 8)) % 251 for i in range(40 * 1024))


def _aff4_member(blob, name):
    """(data_offset, data_length) of a stored member of a plain zip."""
    at = bytes(blob).find(name.encode() )
    # the local header: name directly after the 30-byte fixed part
    h = at - 30
    nlen, xlen = struct.unpack_from("<HH", blob, h + 26)
    csize, = struct.unpack_from("<I", blob, h + 18)
    return h + 30 + nlen + xlen, csize


def aff4_scenarios():
    import imagebuild_aff4 as b
    data = aff4_content()
    md5, sha1 = hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest()

    def good(**kw):
        return b.build_disk_image([(0, data)], hash_md5=md5, hash_sha1=sha1, **kw)

    def flip_in(member, rel):
        blob = bytearray(good())
        o, n = _aff4_member(blob, member)
        blob[o + (rel if rel >= 0 else n + rel)] ^= 0x40
        return bytes(blob)

    def zero_member(member):
        blob = bytearray(good())
        o, n = _aff4_member(blob, member)
        blob[o:o + n] = bytes(n)
        return bytes(blob)

    def hash_wrong():
        return b.build_disk_image([(0, data)], hash_md5="0" * 32, hash_sha1=sha1)

    def hash_md5_other_sha_ok():
        return b.build_disk_image([(0, data)], hash_md5=hashlib.md5(b"x").hexdigest(), hash_sha1=sha1)

    def truncated():
        blob = good()
        return blob[:len(blob) // 2]

    def no_hash():
        return b.build_disk_image([(0, data)])

    def bare():
        return b.build_bare_image_stream(data)

    def junk_after():
        return good() + b"JUNK" * 1000

    def index_flip():
        blob = bytearray(good())
        o, n = _aff4_member(blob, "data0/00000000.index")
        blob[o + 4] ^= 0x01                     # reserved field of entry 0
        return bytes(blob)

    def index_len_flip():
        blob = bytearray(good())
        o, n = _aff4_member(blob, "data0/00000000.index")
        blob[o + 8] ^= 0x10                     # stored length of entry 0
        return bytes(blob)

    def map_zero():
        blob = bytearray(good())
        o, n = _aff4_member(blob, "map0/map")
        blob[o:o + n] = bytes(n)
        return bytes(blob)

    def uncompressed_flip():
        blob = bytearray(b.build_disk_image([(0, data)], compress=False, hash_md5=md5, hash_sha1=sha1))
        o, n = _aff4_member(blob, "data0/00000000")
        blob[o + 10] ^= 0x01
        return bytes(blob)

    return data, md5, [
        ("aff4_good", good, "DiskImage->Map->ImageStream, MD5+SHA1 stored"),
        ("aff4_flip_compressed", lambda: flip_in("data0/00000000", 20), "flip a byte inside a compressed chunk"),
        ("aff4_flip_uncompressed", uncompressed_flip, "flip a byte in an uncompressed (stored) chunk"),
        ("aff4_zero_bevy", lambda: zero_member("data0/00000000"), "first bevy zeroed"),
        ("aff4_index_stored_len_flip", index_len_flip, "first bevy index: stored-length field altered"),
        ("aff4_map_zeroed", map_zero, "map member zeroed (all ranges lost)"),
        ("aff4_stored_md5_wrong", hash_wrong, "stored MD5 wrong, SHA1 right"),
        ("aff4_stored_md5_other_sha_ok", hash_md5_other_sha_ok, "stored MD5 of something else, SHA1 right"),
        ("aff4_no_hash", no_hash, "no aff4:hash at all"),
        ("aff4_bare_stream", bare, "bare ImageStream (no stored hash possible)"),
        ("aff4_truncated_half", truncated, "file cut in half (central directory lost)"),
        ("aff4_junk_after_eocd", junk_after, "junk appended after the zip end record"),
    ]


def run_aff4_scenario(root, truth, sid, make, desc):
    work = os.path.join(root, "w_" + sid)
    os.makedirs(work)
    path = os.path.join(work, "image.aff4")
    write_file(path, make())
    st = run_strata(path)
    v = st.get("verify") or {}
    findings = st.get("findings") or []
    codes = []
    claim = strata_claim(st)
    if v:
        data_ok = v["computed_md5"] == truth
        if claim == "match" and not data_ok:
            codes.append("FALSE_MATCH")
        if not data_ok and not findings and claim in ("nohash", "match"):
            codes.append("SILENT")
        if not data_ok and not findings and claim == "mismatch":
            codes.append("MISMATCH_UNFLAGGED")
    rec = {"id": sid, "desc": desc, "ref": {"verdict": "known-content"}, "pyewf": None,
           "strata": st, "codes": codes, "files": ["image.aff4"]}
    return rec, (sid, "known", "-", label_strata(st), (v.get("computed_md5") or "-")[:8],
                 ",".join(codes) or "-", "")


# -- base images ----------------------------------------------------------------------

def make_raw(path, size_chunks=256):
    """8 MiB: three quarters compressible, one quarter incompressible (from
    SHA-256, so the same bytes every run)."""
    out = bytearray()
    for i in range(size_chunks):
        if i % 4 == 0:
            blk = b"".join(hashlib.sha256(b"strata-hashaudit %d %d" % (i, k)).digest()
                           for k in range(1024))
        else:
            blk = (b"strata %04d " % i) * 2730
        out += blk[:32768].ljust(32768, b"\0")
    write_file(path, out)


def make_random_raw(path, size=4 << 20):
    """Incompressible bytes (SHA-256 counter stream, same every run)."""
    out = bytearray()
    i = 0
    while len(out) < size:
        out += hashlib.sha256(b"strata-random %d" % i).digest()
        i += 1
    write_file(path, bytes(out[:size]))


def acquire(tools, raw, outdir, stem, compression, segsize, fmt="encase6", spc=None):
    cmd = [tools, "-u", "-q", "-t", os.path.join(outdir, stem),
           "-c", compression, "-d", "sha1", "-S", segsize, "-C", "case",
           "-e", "examiner", "-f", fmt]
    if spc:
        cmd += ["-b", str(spc)]
    cmd.append(raw)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError("ewfacquire failed: " + r.stdout[-300:] + r.stderr[-300:])


def make_builder(outdir, stem):
    import imagebuild_ewf as b
    data = b.media(sectors=60 * 4)
    segs = b.build_e01(data, per_segment=20)
    for i, blob in enumerate(segs):
        write_file(os.path.join(outdir, "%s.E%02d" % (stem, i + 1)), blob)
    return hashlib.md5(data).hexdigest()


def make_builder_odd(outdir, stem):
    import imagebuild_ewf as b
    data = b.media(sectors=243)
    for i, blob in enumerate(b.build_e01(data, per_segment=20)):
        write_file(os.path.join(outdir, "%s.E%02d" % (stem, i + 1)), blob)
    return hashlib.md5(data).hexdigest()


def make_ex_builder(outdir, stem, length=64 * 1024):
    import imagebuild_ewf2 as b
    data = bytes((i * 31 + (i >> 7)) % 253 for i in range(length))
    blob = b.build_ex01(data, md5=hashlib.md5(data).digest(), sha1=hashlib.sha1(data).digest())
    write_file(os.path.join(outdir, "%s.Ex01" % stem), blob)
    return hashlib.md5(data).hexdigest()


PUBLIC = [  # (base, file name, url, sha256): small public E01s written by libewf-era tools
    ("pub_ext2", "ext2.E01",
     "https://raw.githubusercontent.com/log2timeline/dfvfs/main/test_data/ext2.E01",
     "ab9ea9a4951b74c37025ba40a978e85b1e4a0d94438080afb636144170d3f35b"),
]


def fetch_public(root):
    """Download the pinned public images; returns {base: directory}. A failed
    download or a changed file is skipped, never trusted."""
    import urllib.request
    out = {}
    for base, name, url, digest in PUBLIC:
        d = os.path.join(root, "base_" + base)
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, name)
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                blob = r.read(8 << 20)
        except Exception as exc:                                  # noqa: BLE001
            print("note: %s not fetched (%s); skipped" % (name, exc))
            continue
        if hashlib.sha256(blob).hexdigest() != digest:
            print("note: %s does not match its pinned sha256; skipped" % name)
            continue
        write_file(path, blob)
        out[base] = d
    return out


def build_bases(root, tools):
    """Returns ({base name: directory}, {base name: md5 of acquired bytes}, raw path)."""
    raw = os.path.join(root, "raw.dd")
    make_raw(raw)
    raw_md5 = hashlib.md5(open(raw, "rb").read()).hexdigest()
    bases, truth = {}, collections.defaultdict(lambda: raw_md5)
    old = shutil.which("ewfacquire")
    for stem, comp, size in (("comp", "best", "1M"), ("nocomp", "none", "3M")):
        d = os.path.join(root, "base_" + stem)
        os.makedirs(d)
        acquire(old, raw, d, stem, comp, size)
        bases[stem] = d
    for stem, comp, fmt in (("fmt_fast", "fast", "ewfx"), ("fmt_emptyblock", "empty-block", "encase5"),
                            ("fmt_ftk", "none", "ftk"), ("fmt_smart", "best", "smart"),
                            ("fmt_encase2", "fast", "encase2")):
        d = os.path.join(root, "base_" + stem)
        os.makedirs(d)
        acquire(old, raw, d, stem, comp, "100M", fmt)
        bases[stem] = d
    rnd = os.path.join(root, "random.dd")
    make_random_raw(rnd)
    rnd_md5 = hashlib.md5(open(rnd, "rb").read()).hexdigest()
    for fmt, spc in RANDOM_FORMATS:
        stem = "rnd_%s_%d" % (fmt, spc)
        d = os.path.join(root, "base_" + stem)
        os.makedirs(d)
        try:
            acquire(old, rnd, d, stem, "best", "1M", fmt, spc)
        except RuntimeError as exc:
            print("note: %s not built (%s); skipped" % (stem, str(exc)[:80]))
            shutil.rmtree(d, ignore_errors=True)
            continue
        bases[stem] = d
        truth[stem] = rnd_md5
    odd = os.path.join(root, "odd.dd")
    write_file(odd, open(rnd, "rb").read()[:1 << 20][:-412])      # not a whole sector
    d = os.path.join(root, "base_odd_size")
    os.makedirs(d)
    acquire(old, odd, d, "odd_size", "best", "100M")
    bases["odd_size"] = d
    truth["odd_size"] = hashlib.md5(open(odd, "rb").read()).hexdigest()
    d = os.path.join(root, "base_builder")
    os.makedirs(d)
    truth["builder"] = make_builder(d, "builder")
    bases["builder"] = d
    d = os.path.join(root, "base_builder_odd")
    os.makedirs(d)
    truth["builder_odd"] = make_builder_odd(d, "builder_odd")
    bases["builder_odd"] = d
    if tools.get("acquire2"):
        for stem, comp, size in (("ex_comp", "best", "1M"), ("ex_nocomp", "none", "3M")):
            d = os.path.join(root, "base_" + stem)
            os.makedirs(d)
            acquire(tools["acquire2"], raw, d, stem, comp, size, "encase7-v2")
            bases[stem] = d
    d = os.path.join(root, "base_ex_builder")
    os.makedirs(d)
    truth["ex_builder"] = make_ex_builder(d, "ex_builder")
    bases["ex_builder"] = d
    d = os.path.join(root, "base_ex_builder_odd")
    os.makedirs(d)
    truth["ex_builder_odd"] = make_ex_builder(d, "ex_builder_odd", 64 * 1024 - 512)
    bases["ex_builder_odd"] = d
    bases.update(fetch_public(root))
    truth["pub_ext2"] = None            # no ground truth: the reference's own computed MD5
    return bases, truth, raw


# -- references ---------------------------------------------------------------------------

def find_tools():
    """ewfverify binaries, newest first: STRATA_EWFTOOLS_DIR (a libewf >= 2022
    build, which also reads Ex01), then PATH (the distribution's)."""
    refs, seen = [], set()
    cands = []
    for d in (os.environ.get("STRATA_EWFTOOLS_DIR"),):
        if d and os.path.exists(os.path.join(d, "ewfverify")):
            cands.append((os.path.join(d, "ewfverify"), os.path.join(d, "ewfacquire")))
    if shutil.which("ewfverify"):
        cands.append((shutil.which("ewfverify"), shutil.which("ewfacquire")))
    for v, a in cands:
        ver = tool_version(v)
        if ver in seen:
            continue
        seen.add(ver)
        refs.append({"verify": v, "acquire": a, "version": ver,
                     "ex01": ver.split()[-1] >= "20220000" and ver.split()[-1].isdigit()})
    return refs


def _ewfverify_once(prog, first, digest):
    cmd = [prog, "-q"] + (["-d", digest] if digest else []) + [first]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return {"verdict": "timeout", "text": "timeout"}
    text = r.stdout + "\n" + r.stderr
    out = {"rc": r.returncode, "text": text}

    def grab(label):
        m = re.search(label + r":\s*([0-9a-fA-F]{32,40}|N/A)", text)
        return None if not m or m.group(1) == "N/A" else m.group(1).lower()
    out["stored_md5"] = grab("MD5 hash stored in file")
    out["stored_sha1"] = grab("SHA1 hash stored in file")
    out["calc_md5"] = grab("MD5 hash calculated over data")
    out["calc_sha1"] = grab("SHA1 hash calculated over data")
    for algo in ("MD5", "SHA1"):                      # "Additional hash values:" lines
        m = re.search(r"^%s:\s*([0-9a-f]{32,40})" % algo, text, re.M)
        if m and not out["calc_" + algo.lower()]:
            out["calc_" + algo.lower()] = m.group(1)
    out["ok"] = r.returncode == 0 and "SUCCESS" in text
    return out


def run_ewfverify(prog, first):
    """ewfverify as an examiner runs it. libewf 2022+ checks one digest type
    per run (MD5 by default), the 2014 tool checks all it knows; running both
    variants and merging gives the same coverage from either."""
    runs = [_ewfverify_once(prog, first, None), _ewfverify_once(prog, first, "sha1")]
    out = {"rc": max(r.get("rc", 1) for r in runs),
           "text": "\n".join(r.get("text", "") for r in runs)}
    for k in ("stored_md5", "stored_sha1", "calc_md5", "calc_sha1"):
        out[k] = next((r[k] for r in runs if r.get(k)), None)
    stored = out["stored_md5"] or out["stored_sha1"]
    if all(r.get("ok") for r in runs):
        out["verdict"] = "verified" if stored else "no-stored"
    elif out["calc_md5"] is None and out["calc_sha1"] is None:
        out["verdict"] = "unreadable"
    elif (out["stored_md5"] and out["calc_md5"] and out["stored_md5"] != out["calc_md5"]) or \
            (out["stored_sha1"] and out["calc_sha1"] and out["stored_sha1"] != out["calc_sha1"]):
        out["verdict"] = "mismatch"
    else:
        out["verdict"] = "failed"
    return out


PYEWF_SCRIPT = r"""
import hashlib, json, sys
import pyewf
first = sys.argv[1]
res = {"opened": False}
try:
    files = pyewf.glob(first)
    h = pyewf.handle()
    h.open(files)
    res["opened"] = True
    res["nfiles"] = len(files)
    res["size"] = h.get_media_size()
    m = hashlib.md5(); n = 0
    try:
        while True:
            b = h.read(1 << 20)
            if not b: break
            m.update(b); n += len(b)
    except Exception as e:
        res["read_error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
    res["read_bytes"] = n
    res["md5"] = m.hexdigest()
    h.close()
except Exception as e:
    res["open_error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
print(json.dumps(res))
"""


def run_pyewf(py, first):
    if not py:
        return None
    try:
        r = subprocess.run([py, "-I", "-c", PYEWF_SCRIPT, first],
                           capture_output=True, text=True, timeout=300)
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception as exc:                                      # noqa: BLE001
        return {"opened": False, "open_error": "harness: %s" % exc}


# -- Strata -------------------------------------------------------------------------------

def run_strata(first):
    out = {"opened": False}
    try:
        img = ewf_engine.open_image(first)
    except Exception as exc:                                      # noqa: BLE001
        out["refused"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
        return out
    try:
        out["opened"] = True
        out["format"] = type(img).__name__
        out["size"] = getattr(img, "size", None)
        try:
            out["verify"] = img.verify()
        except Exception as exc:                                  # noqa: BLE001
            out["verify_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
        try:
            m, pos = hashlib.md5(), 0
            while pos < img.size:
                blk = img.read_at(pos, 1 << 20)
                if not blk:
                    break
                m.update(blk)
                pos += len(blk)
            out["read_md5"], out["read_bytes"] = m.hexdigest(), pos
        except Exception as exc:                                  # noqa: BLE001
            out["read_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        try:
            info = img.info()
            out["findings"] = list(info.get("findings", []))
            out["segments"] = info.get("segments")
        except Exception as exc:                                  # noqa: BLE001
            out["findings"] = ["info() raised %s" % exc]
    finally:
        try:
            img.close()
        except Exception:                                         # noqa: BLE001
            pass
    return out


# -- judging ----------------------------------------------------------------------------------

def strata_claim(s):
    """What verify() amounts to: 'match' when every stored hash it has matches
    (at least one), 'mismatch' when any stored hash does not, 'nohash' when
    it has none, 'refused' / 'error'.  verify() itself returns the two flags
    separately; a caller has to combine them like this."""
    if not s["opened"]:
        return "refused"
    v = s.get("verify")
    if not v:
        return "error"
    checks = []
    if v.get("stored_md5"):
        checks.append(bool(v.get("md5_match")))
    if v.get("stored_sha1"):
        checks.append(bool(v.get("sha1_match")))
    if not checks:
        return "nohash"
    return "match" if all(checks) else "mismatch"


def judge(ref, s, truth_md5):
    """Disagreement codes for one EWF scenario.  `truth_md5` is the MD5 of the
    bytes that were acquired, so "the data is intact" is known, not guessed.

    FALSE_MATCH        Strata reports a match over bytes that are not the acquired ones
    SILENT             data wrong, no stored hash to disagree with, no finding
    MISMATCH_UNFLAGGED data wrong, a hash mismatch is the only sign (no finding says why)
    MATCH_UNFLAGGED    reference refuses to verify, Strata reports a match and no
                       finding (the bytes are right; the damage is in the metadata)
    MATCH_FLAGGED      same, but the image has findings and verify() does not say so
                       (its verdict is not "verified_with_findings")
    BAD_VERDICT        verify() carries no `verdict`/`findings`, or the verdict does not
                       follow from its own hashes and findings
    NOHASH_UNFLAGGED   reference refuses, bytes are right, Strata has no stored hash and no
                       finding (a hash that was damaged or cut off reads as "never stored")
    FALSE_ALARM        reference verifies, Strata mismatches / refuses / has no hash
    VERIFY_NE_READ     the hash verify() computed is not the hash of the bytes read_at()
                       serves for the same image (verify hashes what the reader will not show)
    """
    codes = []
    claim = strata_claim(s)
    verdict = ref["verdict"]
    findings = s.get("findings") or []
    v = s.get("verify") or {}
    data_ok = v.get("computed_md5") == truth_md5
    clean = verdict in ("verified", "no-stored")
    if claim == "match" and not data_ok:
        codes.append("FALSE_MATCH")
    # verify() may hash all chunk data when the stored hash covers more than
    # the declared size; it then says so in a finding and keeps the hash of
    # the declared bytes (declared_size_md5), which is what read_at() serves.
    if (v and s.get("read_md5") and s["read_md5"] != v.get("computed_md5")
            and s["read_md5"] != v.get("declared_size_md5")):
        codes.append("VERIFY_NE_READ")
    if s["opened"] and v and not data_ok and not findings:
        codes.append("SILENT" if claim in ("nohash", "match") else "MISMATCH_UNFLAGGED")
    if claim == "nohash" and data_ok and not clean and not findings:
        codes.append("NOHASH_UNFLAGGED")
    if claim == "match" and data_ok and not clean:
        if not findings:
            codes.append("MATCH_UNFLAGGED")
        elif v.get("verdict") != "verified_with_findings":
            codes.append("MATCH_FLAGGED")
    if v:
        want_verdict = {"match": "verified_with_findings" if v.get("findings") else "verified",
                        "mismatch": "mismatch", "nohash": "no_stored_hash"}.get(claim)
        if "findings" not in v or v.get("verdict") != want_verdict:
            codes.append("BAD_VERDICT")
    if clean:
        want = "match" if verdict == "verified" else "nohash"
        if claim != want:
            codes.append("FALSE_ALARM")
    return codes


def label_strata(s):
    c = strata_claim(s)
    if c == "refused":
        return "REFUSED"
    base = {"match": "match", "mismatch": "MISMATCH", "nohash": "no-stored",
            "error": "verify-error"}[c]
    return "%s%s" % (base, "+F%d" % len(s["findings"]) if s.get("findings") else "")


# -- markdown table ---------------------------------------------------------------------------

def _md_cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def _strata_cell(st):
    if not st.get("opened"):
        return "refused"
    v = st.get("verify") or {}
    big = (st.get("per_object") or {}).get("Documents/big.bin")
    if big and big.get("verify"):
        flags = "big.bin md5_ok=%s sha1_ok=%s" % (big["verify"].get("md5_ok"), big["verify"].get("sha1_ok"))
    else:
        flags = "md5_match=%s sha1_match=%s" % (v.get("md5_match"), v.get("sha1_match"))
    return "%s -> %s" % (flags, v.get("verdict", "verify-error"))


def markdown_table(results, refs):
    """The results table of docs/CROSSCHECK-HASHVERIFY-RESULTS.md, generated
    from the run itself so no row is ever edited by hand."""
    versions = [r["version"].split()[-1] for r in refs]
    head = (["scenario"] + ["ewfverify %s" % v[:4] for v in versions]
            + ["pyewf md5", "Strata verify()", "findings", "codes", "what was done"])
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for rec in results:
        st = rec["strata"]
        if "refs" in rec:
            ref_cells = [rec["refs"].get(v, {}).get("verdict", "-") for v in versions]
        else:
            ref_cells = [rec["ref"]["verdict"]] + ["-"] * (len(versions) - 1)
        pye = rec.get("pyewf")
        if not pye:
            pm = "-"
        elif not pye.get("opened") or "read_error" in pye:
            pm = "err"
        else:
            pm = "=" if pye.get("md5") == (st.get("verify") or {}).get("computed_md5") else "differs"
        findings = len(st.get("findings") or []) if st.get("opened") else "-"
        row = [rec["id"]] + ref_cells + [pm, _strata_cell(st), findings,
                                         ",".join(rec["codes"]) or "-", rec["desc"]]
        lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    return "\n".join(lines) + "\n"


# -- main ------------------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--only", action="append", help="scenario id glob (repeatable)")
    ap.add_argument("--keep", help="build everything under this directory and keep it")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--json", help="write full results here")
    ap.add_argument("--markdown", metavar="FILE",
                    help="write the results table as markdown ('-' for stdout); "
                         "docs/CROSSCHECK-HASHVERIFY-RESULTS.md's table is generated this way")
    args = ap.parse_args(argv)

    refs = find_tools()
    if not refs:
        print("SKIP: ewfverify not installed (apt-get install ewf-tools)")
        return 0
    py, pyver = find_pyewf_python()
    print("references: %s; pyewf %s; md5sum/sha1sum/split (coreutils)" % (
        "; ".join(r["version"] for r in refs), pyver or "not available"))
    primary = refs[0]
    ex_refs = [r for r in refs if r["ex01"]]
    tools = {"acquire2": ex_refs[0]["acquire"] if ex_refs else None}
    if not ex_refs:
        print("note: no libewf >= 2022 found (STRATA_EWFTOOLS_DIR): Ex01 scenarios use "
              "only the builder image, with no Ex01-capable reference; skipped")

    root = args.keep or tempfile.mkdtemp(prefix="hashaudit-")
    os.makedirs(root, exist_ok=True)
    try:
        bases, truth, raw = build_bases(root, tools)
        raw_md5 = truth["comp"]
        results, rows = [], []

        def want(sid):
            return not args.only or any(fnmatch.fnmatchcase(sid, g) for g in args.only)

        for sid, base, mut, desc in SCENARIOS + EX2_SCENARIOS:
            if not want(sid):
                continue
            if base not in bases or (sid.startswith("ex_") and not ex_refs):
                continue
            work = os.path.join(root, "w_" + sid)
            shutil.copytree(bases[base], work)
            try:
                mut(work, "builder_odd" if base == "builder_odd" else base)
            except Exception as exc:                              # noqa: BLE001
                print("scenario %s: mutation failed: %r" % (sid, exc))
                continue
            names = sorted(os.listdir(work))
            firsts = [n for n in names if re.search(r"\.([EeSs]|Ex)01$", n)] or names
            first = os.path.join(work, firsts[0])
            if sid.endswith("delete_first"):
                first = os.path.join(work, [n for n in names if re.search(r"02$", n)][0])
            usable = [r for r in refs if r["ex01"] or not sid.startswith("ex_")]
            runs = [(r["version"].split()[-1], run_ewfverify(r["verify"], first)) for r in usable]
            ref = runs[0][1]
            pye = run_pyewf(py, first)
            st = run_strata(first)
            if truth[base] is None:
                truth[base] = ref.get("calc_md5")
            codes = judge(ref, st, truth[base])
            rec = {"id": sid, "desc": desc, "files": names,
                   "refs": {k: {kk: vv for kk, vv in v.items() if kk != "text"} for k, v in runs},
                   "ref": {k: v for k, v in ref.items() if k != "text"}, "ref_text": ref.get("text", ""),
                   "pyewf": pye, "strata": st, "codes": codes, "truth_md5": truth[base]}
            results.append(rec)
            vers = "/".join(v["verdict"] for _k, v in runs)
            pm = "-"
            if pye:
                pm = pye["md5"][:8] if pye.get("opened") and "read_error" not in pye else "pyewf:err"
            rows.append((sid, vers, pm, label_strata(st),
                         (st.get("verify") or {}).get("computed_md5", "-")[:8], ",".join(codes) or "-", ""))
            if args.verbose:
                print("--", sid, desc)
                for k, v in runs:
                    print("   ewfverify %s rc=%s %s" % (k, v.get("rc"), v["verdict"]))
                print("   pyewf:", pye)
                print("   strata:", {k: v for k, v in st.items() if k != "verify"}, st.get("verify"))

        for sid, layout, mut, desc in RAW_SCENARIOS:
            if want(sid):
                rec, row = run_raw_scenario(root, raw, sid, layout, mut, desc, raw_md5)
                results.append(rec)
                rows.append(row)

        ad1_b, ad1_specs_ = ad1_specs()
        for spec in ad1_specs_:
            if want(spec[0]):
                rec, row = run_ad1_scenario(root, spec)
                results.append(rec)
                rows.append(row)

        a_truth, a_md5, a_specs = aff4_scenarios()
        for sid, make, desc in a_specs:
            if want(sid):
                rec, row = run_aff4_scenario(root, a_md5, sid, make, desc)
                results.append(rec)
                rows.append(row)

        print("\nacquired bytes md5 %s\n" % raw_md5)
        print("%-30s %-18s %-9s %-16s %-9s %s" % (
            "scenario", "ewfverify(s)", "pyewf md5", "strata", "str md5", "disagreement"))
        fired, new_total = set(), []
        for rec, r in zip(results, rows):
            new = []
            for c in rec["codes"]:
                if (rec["id"], c) in KNOWN:
                    fired.add((rec["id"], c))
                else:
                    new.append(c)
            rec["new"] = new
            if new:
                new_total.extend((rec["id"], c) for c in new)
            print("%-30s %-18s %-9s %-16s %-9s %s %s" % (r[:6] + ("NEW" if new else "",)))
        stale = [k for k in KNOWN if k not in fired and any(want(k[0]) for _ in (0,))
                 and any(rec["id"] == k[0] for rec in results)]
        if args.json:
            with open(args.json, "w") as fh:
                json.dump({"raw_md5": raw_md5, "refs": refs, "pyewf": pyver, "results": results}, fh, indent=1, default=str)
        if args.markdown:
            table = markdown_table(results, refs)
            if args.markdown == "-":
                print("\n" + table)
            else:
                with open(args.markdown, "w") as fh:
                    fh.write(table)
        if stale:
            print("\nSTALE known entries (no longer fire): %s" % stale)
        if new_total:
            print("\nUNEXPECTED disagreements: %s" % new_total)
        if stale and not ex_refs:
            print("(stale entries are only fatal with a libewf >= 2022 reference, "
                  "whose verdicts the KNOWN list was written against)")
            stale = []
        return 1 if (new_total or stale) else 0
    finally:
        if not args.keep:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
