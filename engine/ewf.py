import bisect
import io
import os
import re
import struct
import threading

from . import appleenc as appleenc_mod
from . import chain as chain_mod
from . import vhdx as vhdx_mod
from . import vhd as vhd_mod
from . import ad1 as ad1_mod
from . import vmdk as vmdk_mod
from . import vdi as vdi_mod
from . import qcow2 as qcow2_mod
from . import dmg as dmg_mod
from . import sparse as sparse_mod
from . import aff4 as aff4_mod
from . import ewf2 as ewf2_mod
from . import memimage as mem_mod
from .inflate import DAMAGED, ENDED, STOPPED, inflate_ended
import zlib
from collections import OrderedDict

from . import verdict as verdict_mod
from .text import t as _t

EVF_SIG = b"EVF\x09\x0d\x0a\xff\x00"
LVF_SIG = b"LVF\x09\x0d\x0a\xff\x00"
EVF2_SIG = b"EVF2\x0d\x0a\x81\x00"

SECTION_DESC = 76
FILE_HEADER = 13

# Every size below comes from the segment file itself, so each read is bounded
# by what the format can legitimately hold rather than by what a damaged or
# hostile descriptor claims.  Real metadata sections are a few KB; EnCase's
# largest chunk is 32768 sectors.
MAX_METADATA_SECTION = 1 << 20
MAX_HEADER_SECTION = 16 << 20
MAX_CHUNK_SIZE = 64 << 20
MAX_TABLE_ENTRIES = 1 << 20
SECTOR_SIZES = (512, 1024, 2048, 4096)

class EwfError(Exception):
    pass

class Section:
    __slots__ = ("type", "start", "next_offset", "size", "data_start", "data_size")

    def __init__(self, type_, start, next_offset, size):
        self.type = type_
        self.start = start
        self.next_offset = next_offset
        self.size = size
        self.data_start = start + SECTION_DESC
        self.data_size = max(0, size - SECTION_DESC)

    def __repr__(self):
        return "<Section %s @%d size=%d>" % (self.type, self.start, self.size)

class Chunk:
    __slots__ = ("seg", "offset", "length", "compressed")

    def __init__(self, seg, offset, length, compressed):
        self.seg = seg
        self.offset = offset
        self.length = length
        self.compressed = compressed

def _has_ewf_signature(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(8) in (EVF_SIG, LVF_SIG, EVF2_SIG)
    except OSError:
        return False

def discover_segments(path):
    base, ext = os.path.splitext(path)
    directory = os.path.dirname(os.path.abspath(path)) or "."
    prefix = os.path.basename(base)
    if len(ext) == 4:
        return _discover_segments_v1(path, ext, directory, prefix)
    if len(ext) == 5 and ext[3:5].isdigit():
        return _discover_segments_v2(path, ext, directory, prefix)
    return [path]

def _discover_segments_v1(path, ext, directory, prefix):
    stem = ext[1]
    pattern = re.compile(
        r"^" + re.escape(prefix) + r"\.(" + re.escape(stem) + r"[0-9]{2}|"
        + re.escape(stem.upper()) + r"[A-Z]{2}|[A-Z]{3})$",
        re.IGNORECASE,
    )
    return _ordered_v1(path, matching(directory, pattern))

def matching(directory, pattern):
    """What `directory` holds under names that `pattern` matches."""
    found = []
    for name in os.listdir(directory):
        if pattern.match(name):
            found.append(os.path.join(directory, name))

    # In no order: the system gives none.
    return found

def _ordered_v1(path, found):
    # Past .E99 segments are lettered (.EAA ... .ZZZ), which a sidecar such
    # as notes.txt also matches. Lettered names only count once .E99 exists,
    # and only when they carry the EWF signature.
    numbered = [p for p in found if os.path.splitext(p)[1][2:].isdigit()]
    if any(os.path.splitext(p)[1][2:] == "99" for p in numbered):
        found = numbered + [p for p in found
                            if p not in numbered and _has_ewf_signature(p)]
    else:
        found = numbered

    def order(p):
        e = os.path.splitext(p)[1][1:].upper()
        if e[1:].isdigit():
            return (0, int(e[1:]))
        return (1, e)

    return sorted(found, key=order) if found else [path]

def _discover_segments_v2(path, ext, directory, prefix):
    """EWF2-Ex01/Lx01 segment naming ([ENCASE12] via libewf's EWF2
    documentation): .Ex01 .. .Ex99, then .ExAA .. .ExZZ, then .EyAA ..
    .EzZZ. The documentation itself flags the exact continuation past
    .EzZZ as unverified ("verify this; and then?"), so -- like EWF1's own
    fallback above -- a lettered extension only counts once .[type][x]99
    exists, and only when it carries the EWF signature."""
    type_letter = ext[1]      # "E" (Ex01) or "L" (Lx01)
    pattern = re.compile(
        r"^" + re.escape(prefix) + r"\." + re.escape(type_letter)
        + r"[a-z]([0-9]{2}|[A-Z]{2})$", re.IGNORECASE)
    found = matching(directory, pattern)

    numbered = [p for p in found if os.path.splitext(p)[1][3:].isdigit()]
    if any(os.path.splitext(p)[1][3:] == "99" for p in numbered):
        found = numbered + [p for p in found
                            if p not in numbered and _has_ewf_signature(p)]
    else:
        found = numbered

    def order(p):
        e = os.path.splitext(p)[1]         # e.g. ".Ex01" or ".ExAA"
        series, rest = e[2].lower(), e[3:]
        if rest.isdigit():
            return (series, 0, int(rest))
        return (series, 1, rest.upper())

    return sorted(found, key=order) if found else [path]

MAX_SEGMENTS = 20000


def _ranges(numbers, name, limit=6):
    """Compact "a, b-c, d" text for a sorted list of ints, `name` formatting
    each end; at most `limit` runs are shown."""
    runs = []
    for n in numbers:
        if runs and n == runs[-1][1] + 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    text = ", ".join(name(a) if a == b else "%s-%s" % (name(a), name(b))
                     for a, b in runs[:limit])
    if len(runs) > limit:
        text += " and %d more run(s)" % (len(runs) - limit)
    return text


def _set_letter(paths):
    """First letter of a v1 set's extensions (E, L or S), upper case, taken
    from a numbered member (.E01); None when no member is numbered."""
    for p in paths:
        ext = os.path.splitext(p)[1]
        if len(ext) == 4 and ext[2:].isdigit() and ext[1].isalpha():
            return ext[1].upper()
    return None


def _name_number(path, base=None):
    """Segment number a file name claims (.E01 = 1, .E99 = 99, .EAA = 100,
    .EZZ = 775, .FAA = 776), or None when the extension does not fit the
    set's naming (`base` is the set's first letter: E, L or S)."""
    ext = os.path.splitext(path)[1]
    if len(ext) != 4 or base is None:
        return None
    first, tail = ext[1].upper(), ext[2:]
    if tail.isdigit():
        return int(tail) if first == base else None
    letters = ext[1:].upper()
    if letters.isalpha() and letters.isascii() and first >= base:
        return (100 + (ord(first) - ord(base)) * 676
                + (ord(letters[1]) - 65) * 26 + (ord(letters[2]) - 65))
    return None


def _segment_name(like, number, base=None):
    """File name of segment `number` in the set `like` belongs to."""
    stem, ext = os.path.splitext(os.path.basename(like))
    letter = ext[1:2] or "E"
    base = (base or letter).upper()
    if number < 100:
        name_ext = base + "%02d" % number
    else:
        n = number - 100
        name_ext = (chr(min(90, ord(base) + n // 676))
                    + chr(65 + (n // 26) % 26) + chr(65 + n % 26))
    if letter.islower():
        name_ext = name_ext.lower()
    return "%s.%s" % (stem, name_ext)


class EwfImage:

    def __init__(self, path, cache_chunks=64):
        self.path = path
        self.segment_paths = discover_segments(path)
        self._handles = {}
        self.header = {}
        self.chunks = []
        self.chunk_size = 32768
        self.sectors_per_chunk = 64
        self.bytes_per_sector = 512
        self.sector_count = 0
        self.media_type = None
        self.compression_level = 0
        self.stored_md5 = None
        self.stored_sha1 = None
        self.sections = []
        self.findings = []
        self._finding_seen = set()
        self._declared_chunks = None
        self._volume_seen = False
        self._seg_nums = []
        self._missing_segments = []
        self._seg_end = []
        self._seg_chunks = {}
        self._hash_md5 = None
        self._digest_md5 = None
        self._digest_sha1 = None
        self._cache = OrderedDict()
        self._cache_max = cache_chunks
        self._io_lock = threading.Lock()
        self._pos = 0
        self._seg_sizes = {}
        try:
            self._parse()
        except BaseException:
            # Otherwise a failed open leaves the evidence files held open,
            # which on Windows keeps them locked.
            self.close()
            raise

    def _fh(self, seg):
        h = self._handles.get(seg)
        if h is None:
            h = open(self.segment_paths[seg], "rb")
            self._handles[seg] = h
        return h

    def _seg_size(self, seg):
        size = self._seg_sizes.get(seg)
        if size is None:
            size = os.fstat(self._fh(seg).fileno()).st_size
            self._seg_sizes[seg] = size
        return size

    def _read_bounded(self, seg, offset, size, cap):
        """Read `size` bytes at `offset`, but never past the end of the
        segment and never more than `cap`.  Returns (data, clipped)."""
        end = self._seg_size(seg)
        if offset < 0 or offset >= end:
            return b"", size > 0
        want = min(size, end - offset, cap)
        fh = self._fh(seg)
        fh.seek(offset)
        return fh.read(want), want < size

    def close(self):
        for h in self._handles.values():
            h.close()
        self._handles.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _note(self, message):
        """Record a finding once: a chunk read twice (cache eviction, a second
        verify) must not list the same problem twice."""
        if message not in self._finding_seen:
            self._finding_seen.add(message)
            self.findings.append(message)

    def _seg_name(self, seg_index):
        try:
            return os.path.basename(self.segment_paths[seg_index])
        except (IndexError, TypeError):
            return "segment %s" % seg_index

    def _order_segments(self):
        """Order the segment files by the number in their own file header
        (u16 at offset 9), not by name, and report what the set is missing,
        repeats or mislabels.  Nothing here refuses to open the image."""
        infos = []
        # A lone file (renamed disk.ewf, x.bin) has no set naming to check
        # its name against.
        base = (_set_letter(self.segment_paths)
                if len(self.segment_paths) > 1 else None)
        for idx, p in enumerate(self.segment_paths):
            # Through the reader's own handle, so the header is read by the
            # same open as the rest of the segment.
            fh = self._fh(idx)
            fh.seek(0)
            head = fh.read(FILE_HEADER)
            if head[:8] not in (EVF_SIG, LVF_SIG):
                raise EwfError(_t("ewf.ewf_segment_file") % p)
            number = struct.unpack("<H", head[9:11])[0] if len(head) >= 11 else 0
            infos.append((number, idx, p, _name_number(p, base)))
        by_number = {}
        for info in infos:
            by_number.setdefault(info[0], []).append(info)
        kept = []
        for number in sorted(by_number):
            group = by_number[number]
            # Of several files claiming one number, the one whose name agrees
            # with it is the likelier original.
            group.sort(key=lambda i: (i[3] != number, i[1]))
            kept.append(group[0])
            for extra in group[1:]:
                self._note(
                    "Segment number %d is claimed by more than one file (%s "
                    "and %s); only %s was read."
                    % (number, os.path.basename(group[0][2]),
                       os.path.basename(extra[2]),
                       os.path.basename(group[0][2])))
        for number, _idx, p, named in kept:
            if named is not None and number != named:
                self._note(
                    "%s is named as segment %d but its file header says it is "
                    "segment %d; segments are read in header-number order."
                    % (os.path.basename(p), named, number))
        self.segment_paths = [i[2] for i in kept]
        # Handles were keyed by position in the name order; drop them now
        # the order may have changed.
        while self._handles:
            self._handles.popitem()[1].close()
        self._seg_sizes = {}
        self._seg_nums = [i[0] for i in kept]
        if kept:
            first = self.segment_paths[0]
            have = set(self._seg_nums)
            # Plausible numbers only: a damaged header can claim 2**31.
            present = sorted(n for n in have if n <= MAX_SEGMENTS)
            wild = sorted(n for n in have if n > MAX_SEGMENTS)
            top = present[-1] if present else 0
            missing = [n for n in range(1, top + 1) if n not in have] \
                if top else []
            self._missing_segments = missing
            if wild:
                self._note(
                    "Segment header number(s) %s are not plausible segment "
                    "numbers; the header(s) are damaged."
                    % ", ".join(str(n) for n in wild[:4]))
            if missing:
                shown = _ranges(missing, lambda n: _segment_name(
                    first, n, base))
                self._note(
                    "%s %s missing from the segment set (the file headers "
                    "number %s); the data %s held is not present."
                    % ("Segment file" if len(missing) == 1 else "Segment files",
                       shown + (" is" if len(missing) == 1 else " are"),
                       ", ".join(str(n) for n in sorted(have)[:12])
                       + (" ..." if len(have) > 12 else ""),
                       "it" if len(missing) == 1 else "they"))
        else:
            self._missing_segments = []

    def _parse(self):
        self._order_segments()
        for seg_index, seg_path in enumerate(self.segment_paths):
            fh = self._fh(seg_index)
            fh.seek(0)
            sig = fh.read(8)
            if sig not in (EVF_SIG, LVF_SIG):
                raise EwfError(_t("ewf.ewf_segment_file") % seg_path)
            fh.read(5)

            offset = FILE_HEADER
            pending = None            # (table record, table2 record or None)
            sectors_extent = None
            last_type = None
            self._seg_chunks[seg_index] = []
            guard = 0
            while True:
                guard += 1
                if guard > 200000:
                    self._note("Section chain in segment %d exceeded "
                               "sane length; stopped." % seg_index)
                    break
                sec = self._read_section(seg_index, offset)
                if sec is None:
                    break
                self.sections.append((seg_index, sec))
                last_type = sec.type
                if pending is not None and sec.type != "table2":
                    self._flush_table(seg_index, pending)
                    pending = None

                if sec.type == "sectors":
                    sectors_extent = (sec.data_start, sec.start + sec.size)
                elif sec.type in ("volume", "disk"):
                    self._parse_volume(seg_index, sec)
                elif sec.type == "data":
                    self._parse_data(seg_index, sec)
                elif sec.type == "header2":
                    self._parse_header(seg_index, sec, utf16=True)
                elif sec.type == "header":
                    # Read for its checks even when header2 already gave the
                    # details.
                    self._parse_header(seg_index, sec, utf16=False,
                                       populate=not self.header)
                elif sec.type == "table":
                    pending = [self._read_table(sec, seg_index, sectors_extent),
                               None]
                elif sec.type == "table2":
                    rec = self._read_table(sec, seg_index, sectors_extent)
                    if pending is None:
                        pending = [None, rec]
                    else:
                        pending[1] = rec
                elif sec.type == "digest":
                    self._parse_digest(seg_index, sec)
                elif sec.type == "hash":
                    self._parse_hash(seg_index, sec)

                if sec.type in ("next", "done"):
                    break
                if sec.next_offset <= sec.start:
                    self._note(
                        "Section '%s' at %d has a non-advancing next pointer "
                        "(possible cyclic chain)." % (sec.type, sec.start))
                    break
                offset = sec.next_offset
            if pending is not None:
                self._flush_table(seg_index, pending)
            self._seg_end.append(last_type)

        self._assemble()

        if not self.chunks:
            raise EwfError(_t("ewf.chunk_table_found_evidence"))

        self.size = self.sector_count * self.bytes_per_sector
        if self.size == 0:
            self.size = len(self.chunks) * self.chunk_size
        self._reconcile_hashes()
        self._check_segment_ends()

    def _check_segment_ends(self):
        n = len(self.segment_paths)
        for i, end in enumerate(self._seg_end):
            want = "done" if i == n - 1 else "next"
            if end == want:
                continue
            name = os.path.basename(self.segment_paths[i])
            if i == n - 1:
                self._note(
                    "The last segment (%s) does not end with a 'done' "
                    "section (it ends with %s); the set is incomplete or the "
                    "file is cut off." % (name, "'%s'" % end if end
                                          else "no section"))
            else:
                self._note(
                    "Segment %s does not end with a 'next' section (it ends "
                    "with %s); it may be cut off."
                    % (name, "'%s'" % end if end else "no section"))

    def _assemble(self):
        """Join the per-segment chunk lists into self.chunks, compare their
        count with what the volume declares, and keep chunks at their true
        offsets when whole segments are missing and the count allows it."""
        order = range(len(self.segment_paths))
        present = sum(len(self._seg_chunks.get(i, [])) for i in order)
        declared = self._declared_chunks or None
        expected = None
        if self.sector_count and self.bytes_per_sector and self.chunk_size:
            expected = -(-self.sector_count * self.bytes_per_sector
                         // self.chunk_size)
        if declared and expected and declared != expected:
            self._note(
                "The volume section declares %d chunks, but its sector count "
                "(%d sectors of %d bytes in %d-byte chunks) needs %d."
                % (declared, self.sector_count, self.bytes_per_sector,
                   self.chunk_size, expected))
        if expected and declared and declared != expected \
                and present != expected:
            self._note(
                "The chunk tables hold %d chunks where the declared sector "
                "count needs %d." % (present, expected))
        target = declared or expected
        if target and present != target:
            self._note(
                "The chunk tables hold %d chunks where the %s %d."
                % (present, "volume section declares" if declared
                   else "declared sector count needs", target))

        # Whole segments missing: where they sat is known from the numbers.
        nums = self._seg_nums
        runs = []                      # (index of the file after the gap)
        prev = 0
        for i, n in enumerate(nums):
            if n > prev + 1:
                runs.append(i)
            prev = n
        gap_at = None
        if len(runs) == 1:
            tail_done = bool(self._seg_end) and self._seg_end[-1] == "done"
            missing_chunks = (declared or 0) - present
            if (declared and declared == expected and tail_done
                    and 0 < missing_chunks <= MAX_TABLE_ENTRIES * 16):
                gap_at = (runs[0], missing_chunks)
        elif runs:
            self._note(
                "More than one stretch of segments is missing, so the chunks "
                "after the first gap cannot be placed at their true "
                "offsets; data read after it is from the wrong place.")

        self.chunks = []
        for i in order:
            if gap_at and gap_at[0] == i:
                self.chunks.extend([None] * gap_at[1])
            self.chunks.extend(self._seg_chunks.get(i, []))
        if gap_at:
            self._note(
                "The %d chunks held by the missing segment(s) are read as "
                "zeros; the chunks after them are kept at their true "
                "offsets." % gap_at[1])
        elif runs and len(runs) == 1:
            self._note(
                "The chunks after the missing segment(s) cannot be placed at "
                "their true offsets (the volume's chunk count is absent, "
                "inconsistent, or the set also lacks its end), so they are "
                "read from the wrong position.")

    def _reconcile_hashes(self):
        self.stored_md5 = self._digest_md5 or self._hash_md5
        self.stored_sha1 = self._digest_sha1
        if self._digest_md5 and self._hash_md5 \
                and self._digest_md5 != self._hash_md5:
            self._note(
                "The MD5 in the 'hash' section (%s) and the MD5 in the "
                "'digest' section (%s) disagree; the 'digest' value is used."
                % (self._hash_md5, self._digest_md5))

    def _read_section(self, seg, offset):
        raw, _ = self._read_bounded(seg, offset, SECTION_DESC, SECTION_DESC)
        if len(raw) < SECTION_DESC:
            if offset >= self._seg_size(seg):
                self._note(
                    "Section pointer %d is past the end of segment %d; "
                    "stopped." % (offset, seg))
            return None
        type_ = raw[0:16].split(b"\x00")[0].decode("ascii", "replace")
        next_offset, size = struct.unpack("<QQ", raw[16:32])
        stored = struct.unpack("<I", raw[72:76])[0]
        if zlib.adler32(raw[:72]) & 0xFFFFFFFF != stored:
            self._note(
                "Section descriptor checksum mismatch at offset %d in %s "
                "(type '%s')." % (offset, self._seg_name(seg), type_))
        if not type_:
            return None
        return Section(type_, offset, next_offset, size)

    def _section_data(self, seg, sec, cap):
        data, clipped = self._read_bounded(seg, sec.data_start, sec.data_size,
                                           cap)
        if clipped:
            self._note(
                "Section '%s' at %d declares %d bytes; only %d were read."
                % (sec.type, sec.start, sec.data_size, len(data)))
        return data

    def _check_body(self, sec, data, crc_at):
        """Adler-32 stored in the last four bytes of a section body (volume,
        hash, digest), as libewf checks it.  False when it does not match."""
        stored = struct.unpack("<I", data[crc_at:crc_at + 4])[0]
        computed = zlib.adler32(data[:crc_at]) & 0xFFFFFFFF
        if stored != computed:
            self._note(
                "Section '%s' at %d failed its Adler-32 checksum (stored "
                "%08x, computed %08x)." % (sec.type, sec.start, stored,
                                          computed))
            return False
        return True

    def _parse_volume(self, seg, sec):
        data = self._section_data(seg, sec, MAX_METADATA_SECTION)
        if len(data) < 52:
            self._note("Volume section too short to parse.")
            return
        self._volume_seen = True
        self._volume_fields(data)
        self._check_volume_body(sec, data)

    def _check_volume_body(self, sec, data):
        # 1052 bytes for EnCase/ewfx volumes, 94 for the older SMART layout.
        if len(data) == 1052:
            self._check_body(sec, data, 1048)
        elif len(data) == 94:
            self._check_body(sec, data, 90)

    def _parse_data(self, seg, sec):
        """The 'data' section of segment 2 onwards repeats the volume. It
        gives the geometry when segment 1 (which holds the volume) is gone."""
        data = self._section_data(seg, sec, MAX_METADATA_SECTION)
        if len(data) < 52:
            return
        self._check_volume_body(sec, data)
        if not self._volume_seen:
            self._volume_seen = True
            self._volume_fields(data)

    def _volume_fields(self, data):
        self.media_type = data[0]
        chunk_count = struct.unpack("<I", data[4:8])[0]
        self.sectors_per_chunk = struct.unpack("<I", data[8:12])[0] or 64
        self.bytes_per_sector = struct.unpack("<I", data[12:16])[0] or 512
        self.sector_count = struct.unpack("<Q", data[16:24])[0]
        self.media_flags = data[36]
        self.compression_level = data[52] if len(data) > 52 else 0
        if self.bytes_per_sector not in SECTOR_SIZES:
            self._note(
                "Volume section declares %d bytes per sector; using 512."
                % self.bytes_per_sector)
            self.bytes_per_sector = 512
        if self.sectors_per_chunk * self.bytes_per_sector > MAX_CHUNK_SIZE:
            self._note(
                "Volume section declares %d sectors per chunk; using 64."
                % self.sectors_per_chunk)
            self.sectors_per_chunk = 64
        self.chunk_size = self.sectors_per_chunk * self.bytes_per_sector
        self._declared_chunks = chunk_count

    def _parse_header(self, seg, sec, utf16, populate=True):
        blob = self._section_data(seg, sec, MAX_HEADER_SECTION)
        text, over, status = inflate_ended(blob, 1 << 20)
        if over:
            self._note("Header section inflates to more than 1 MB; "
                       "only that much was read.")
        elif text and status != ENDED:
            self._note("Header section at %d is damaged (%s); the case "
                       "details read from it may be wrong."
                       % (sec.start, "its compressed data fails zlib's "
                          "checks" if status == DAMAGED
                          else "its compressed data ends before its checksum"))
        if not text:
            self._note("Header section failed to decompress.")
            return
        if not populate:
            return
        try:
            text = text.decode("utf-16-le" if utf16 else "latin-1")
        except UnicodeDecodeError:
            text = text.decode("latin-1")
        lines = [ln for ln in text.replace("\r\n", "\n").split("\n") if ln.strip()]
        for i, line in enumerate(lines):
            if line.startswith("main") and i + 2 < len(lines):
                keys = lines[i + 1].split("\t")
                vals = lines[i + 2].split("\t")
                names = {
                    "a": "description", "c": "case_number", "n": "evidence_number",
                    "e": "examiner", "t": "notes", "av": "acquiry_software",
                    "ov": "acquiry_os", "m": "acquisition_date",
                    "u": "system_date", "p": "password_hash", "dc": "unknown_dc",
                    "pid": "process_id", "r": "compression",
                }
                for k, v in zip(keys, vals):
                    if v:
                        self.header[names.get(k, k)] = v
                break

    def _read_table(self, sec, seg_index, sectors_extent):
        """The entries of one table (or table2) section, or None when the
        section is too damaged to hold any.  `ok` says whether its checksums
        held."""
        head, _ = self._read_bounded(seg_index, sec.data_start, 24, 24)
        if len(head) < 24:
            self._note("Table section header truncated.")
            return None
        entry_count = struct.unpack("<I", head[0:4])[0]
        base_offset = struct.unpack("<Q", head[8:16])[0]
        stored = struct.unpack("<I", head[20:24])[0]
        ok = True
        if zlib.adler32(head[:20]) & 0xFFFFFFFF != stored:
            self._note("Table header checksum mismatch at %d in %s."
                       % (sec.start, self._seg_name(seg_index)))
            ok = False
        if entry_count == 0 or entry_count > MAX_TABLE_ENTRIES:
            self._note("Table entry count %d is implausible." % entry_count)
            return None

        raw, _ = self._read_bounded(seg_index, sec.data_start + 24,
                                    entry_count * 4, entry_count * 4)
        if len(raw) < entry_count * 4:
            self._note("Table entries truncated at %d in %s."
                       % (sec.start, self._seg_name(seg_index)))
            entry_count = len(raw) // 4
            ok = False
        elif sec.data_size == 24 + entry_count * 4 + 4:
            # (a SMART table carries its chunks inline, with no footer)
            foot, _ = self._read_bounded(
                seg_index, sec.data_start + 24 + entry_count * 4, 4, 4)
            if len(foot) == 4 and (zlib.adler32(raw) & 0xFFFFFFFF
                                   != struct.unpack("<I", foot)[0]):
                self._note("Table entries checksum mismatch at %d in %s."
                           % (sec.start, self._seg_name(seg_index)))
                ok = False
        entries = struct.unpack("<%dI" % entry_count, raw[: entry_count * 4])
        return {"sec": sec, "base": base_offset, "entries": entries,
                "ok": ok, "extent": sectors_extent}

    def _flush_table(self, seg_index, pending):
        """Turn a table (and its table2 backup, when both are there) into
        chunks. A damaged table is replaced by an intact backup."""
        table, backup = pending
        use = table
        if table is not None and backup is not None:
            differ = sum(1 for a, b in zip(table["entries"],
                                           backup["entries"]) if a != b)
            differ += abs(len(table["entries"]) - len(backup["entries"]))
            if differ or table["base"] != backup["base"]:
                self._note(
                    "The table at %d and its backup table2 at %d differ "
                    "(%d of %d entries)." % (
                        table["sec"].start, backup["sec"].start, differ,
                        max(len(table["entries"]), len(backup["entries"]))))
                if not table["ok"] and backup["ok"]:
                    self._note(
                        "The table at %d failed its checksum and table2 "
                        "passed; table2 was used for the chunk offsets."
                        % table["sec"].start)
                    use = backup
        elif table is None:
            use = backup
        if use is None:
            return
        entries, base_offset = use["entries"], use["base"]
        extent = use["extent"]
        limit = extent[1] if extent else use["sec"].start + use["sec"].size
        count = len(entries)
        bad = []
        for i, e in enumerate(entries):
            compressed = bool(e & 0x80000000)
            off = base_offset + (e & 0x7FFFFFFF)
            if i + 1 < count:
                nxt = base_offset + (entries[i + 1] & 0x7FFFFFFF)
                length = nxt - off
            elif limit is not None:
                length = limit - off
            else:
                length = self.chunk_size + 4
            if length <= 0:
                bad.append(i)
                length = self.chunk_size + 4
            self._seg_chunks[seg_index].append(
                Chunk(seg_index, off, length, compressed))
        if bad:
            self._note(
                "%d chunk(s) in segment %d have non-positive length (first: "
                "chunk %d); falling back to nominal size."
                % (len(bad), seg_index, bad[0]))

    def _parse_digest(self, seg, sec):
        d = self._section_data(seg, sec, MAX_METADATA_SECTION)
        if len(d) < 36:
            self._note(
                "The 'digest' section at %d is cut off (%d of 80 bytes), so "
                "the stored MD5 and SHA1 cannot be read." % (sec.start, len(d)))
            return
        crc_ok = True
        if len(d) >= 80:
            crc_ok = self._check_body(sec, d, 76)
        else:
            self._note("The 'digest' section at %d is cut off (%d of 80 "
                       "bytes); its checksum could not be checked."
                       % (sec.start, len(d)))
        md5, sha1 = d[0:16], d[16:36]
        if any(md5):
            self._digest_md5 = md5.hex()
        else:
            self._note("The stored MD5 in the 'digest' section at %d is all "
                       "zeros: it was wiped or never written, and cannot "
                       "confirm the image." % sec.start)
        if any(sha1):
            self._digest_sha1 = sha1.hex()
        elif not any(md5) or not crc_ok:
            self._note("The stored SHA1 in the 'digest' section at %d is all "
                       "zeros: it was wiped or never written, and cannot "
                       "confirm the image." % sec.start)

    def _parse_hash(self, seg, sec):
        d = self._section_data(seg, sec, MAX_METADATA_SECTION)
        if len(d) < 36:
            self._note(
                "The 'hash' section at %d is cut off (%d of 36 bytes)%s."
                % (sec.start, len(d), "" if len(d) >= 16 else
                   ", so the stored MD5 cannot be read"))
        else:
            self._check_body(sec, d, 32)
        if len(d) < 16:
            return
        if any(d[0:16]):
            self._hash_md5 = d[0:16].hex()
        else:
            self._note("The stored MD5 in the 'hash' section at %d is all "
                       "zeros: it was wiped or never written, and cannot "
                       "confirm the image." % sec.start)

    def _want(self, index):
        """Bytes chunk `index` must yield: a full chunk, or what is left of
        the image for the last one."""
        return max(0, min(self.chunk_size, self.size - index * self.chunk_size))

    def _fit(self, index, data, want):
        """Clamp a chunk to its expected length, so a damaged length can
        neither shift later data nor serve bytes past the image."""
        if len(data) > want:
            self._note("Chunk %d holds %d bytes where this image expects %d; "
                       "the extra bytes are ignored." % (index, len(data), want))
            return data[:want]
        if len(data) < want:
            self._note("Chunk %d holds %d bytes where this image expects %d; "
                       "the rest reads as zeros." % (index, len(data), want))
            return data + b"\x00" * (want - len(data))
        return data

    def _chunk(self, index):
        hit = self._cache.get(index)
        if hit is not None:
            self._cache.move_to_end(index)
            return hit
        if index < 0 or index >= len(self.chunks):
            return b""
        c = self.chunks[index]
        want = self._want(index)
        if c is None:
            # Held by a segment that is missing from the set (see _assemble).
            data = b"\x00" * want
            self._remember(index, data)
            return data
        # A stored chunk is at most the chunk plus its checksum; a compressed
        # one can exceed that only by zlib's small worst-case expansion.
        cap = self.chunk_size + self.chunk_size // 64 + 64
        with self._io_lock:
            raw, _ = self._read_bounded(c.seg, c.offset, c.length, cap)
        # Running into the end of the segment is not itself remarkable (a
        # final chunk sized from the nominal chunk size does); a length past
        # what any chunk can be, or an offset outside the file, is.
        if c.length > cap or c.offset >= self._seg_size(c.seg):
            self._note(
                "Chunk %d declares %d bytes at offset %d in segment %d; "
                "only %d could be read." % (index, c.length, c.offset, c.seg,
                                            len(raw)))
        if c.compressed:
            data, over, status = inflate_ended(raw, self.chunk_size)
            if over:
                self._note(
                    "Chunk %d inflates past the %d-byte chunk size this "
                    "image declares; it was cut off there."
                    % (index, self.chunk_size))
            elif not data or status == DAMAGED:
                # Output before zlib rejected the stream is not trustworthy:
                # the checksum that would vouch for it comes at the end.
                self._note("Chunk %d failed to decompress; zero-filled."
                           % index)
                data = b"\x00" * want
            elif len(data) < want:
                # A stream that stops early still yields a plausible prefix.
                # Returned short, it would also end every read at this chunk.
                self._note(
                    "Chunk %d is incomplete: its compressed data %s and gave "
                    "%d of %d bytes; the rest reads as zeros."
                    % (index, "ends early" if status == STOPPED
                       else "decompressed short", len(data), want))
                data = data + b"\x00" * (want - len(data))
            elif status == STOPPED:
                self._note(
                    "Chunk %d's compressed data ends before its checksum, so "
                    "the chunk could not be verified." % index)
        else:
            if len(raw) >= 4:
                payload, crc = raw[:-4], struct.unpack("<I", raw[-4:])[0]
                if zlib.adler32(payload) & 0xFFFFFFFF != crc:
                    self._note("Chunk %d failed its Adler-32 "
                               "integrity check." % index)
                data = payload
            else:
                data = raw
        data = self._fit(index, data, want)
        self._remember(index, data)
        return data

    def _remember(self, index, data):
        self._cache[index] = data
        if len(self._cache) > self._cache_max:
            self._cache.popitem(last=False)

    def read_at(self, offset, length):
        if offset < 0:
            raise ValueError(_t("ewf.negative_offset"))
        if offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        pos = offset
        remaining = length
        while remaining > 0:
            idx = pos // self.chunk_size
            within = pos % self.chunk_size
            data = self._chunk(idx)
            if not data:
                break
            take = data[within:within + remaining]
            if not take:
                break
            out += take
            pos += len(take)
            remaining -= len(take)
        return bytes(out)

    def read(self, n=-1):
        if n < 0:
            n = self.size - self._pos
        d = self.read_at(self._pos, n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = off
        elif whence == io.SEEK_CUR:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos

    def verify(self, progress=None):
        import hashlib
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        # Hash exactly what read_at() serves, so the computed hash is the hash
        # of the image as an examiner reads it (and as libewf reads it).
        block = self.chunk_size * max(1, (1 << 20) // max(1, self.chunk_size))
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, block)
            if not d:
                break
            md5.update(d)
            sha1.update(d)
            pos += len(d)
            if progress:
                progress(pos / float(self.size))
        if pos < self.size:
            self._note("Only %d of the %d bytes this image declares could be "
                       "read; the hashes cover those bytes only."
                       % (pos, self.size))
        result = {
            "computed_md5": md5.hexdigest(),
            "computed_sha1": sha1.hexdigest(),
            "stored_md5": self.stored_md5,
            "stored_sha1": self.stored_sha1,
        }
        result["md5_match"] = (self.stored_md5 is not None
                               and self.stored_md5 == result["computed_md5"])
        result["sha1_match"] = (self.stored_sha1 is not None
                                and self.stored_sha1 == result["computed_sha1"])
        stored_bad = ((self.stored_md5 and not result["md5_match"])
                      or (self.stored_sha1 and not result["sha1_match"]))
        if stored_bad and pos >= self.size:
            tail = self._tail_beyond_size()
            if tail:
                md5.update(tail)
                sha1.update(tail)
                full_md5, full_sha1 = md5.hexdigest(), sha1.hexdigest()
                if ((not self.stored_md5 or self.stored_md5 == full_md5)
                        and (not self.stored_sha1
                             or self.stored_sha1 == full_sha1)):
                    result["declared_size_md5"] = result["computed_md5"]
                    result["declared_size_sha1"] = result["computed_sha1"]
                    result["computed_md5"] = full_md5
                    result["computed_sha1"] = full_sha1
                    result["md5_match"] = bool(self.stored_md5)
                    result["sha1_match"] = bool(self.stored_sha1)
                    self._note(
                        "The stored hash covers all %d bytes of chunk data, "
                        "%d beyond the %d bytes the volume section declares "
                        "(the source size was not a multiple of its sector "
                        "size); it matches only when those extra bytes are "
                        "included."
                        % (self.size + len(tail), len(tail), self.size))
        return verdict_mod.attach(result, self.findings)

    def _tail_beyond_size(self):
        """Chunk data stored past the declared size (the final chunk's bytes
        beyond it, and any chunks after it), unclamped; b"" when none."""
        out = bytearray()
        first = self.size // self.chunk_size if self.chunk_size else 0
        for index in range(first, len(self.chunks)):
            c = self.chunks[index]
            if c is None:
                break
            with self._io_lock:
                raw, _ = self._read_bounded(
                    c.seg, c.offset, c.length,
                    self.chunk_size + self.chunk_size // 64 + 64)
            if c.compressed:
                data, _over, status = inflate_ended(raw, self.chunk_size)
                if status == DAMAGED:
                    break
            else:
                data = raw[:-4] if len(raw) >= 4 else raw
            if index == first:
                data = data[self.size - index * self.chunk_size:]
            out += data
        return bytes(out)

    def info(self):
        return {
            "format": "EWF v1 (E01)",
            "segments": [os.path.basename(p) for p in self.segment_paths],
            "size": self.size,
            "sector_count": self.sector_count,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_chunk": self.sectors_per_chunk,
            "chunk_size": self.chunk_size,
            "chunk_count": len(self.chunks),
            "compression_level": self.compression_level,
            "compressed_chunks": sum(1 for c in self.chunks
                                     if c is not None and c.compressed),
            "media_type": self.media_type,
            "media_flags": getattr(self, "media_flags", 0),
            "stored_md5": self.stored_md5,
            "stored_sha1": self.stored_sha1,
            "acquisition": dict(self.header),
            "findings": list(self.findings),
        }

# Split raw sets are named by the acquisition tool, and every tool names them
# differently: FTK Imager writes .001, Guymager .000 with as many digits as the
# disk needs, and `split` writes .aa or, with -d, .00.  Matching only three
# digits meant a wider set opened as its first piece alone, silently.
SPLIT_NUMERIC = re.compile(r"^(.+)\.([0-9]{2,5})$")
SPLIT_ALPHA = re.compile(r"^(.+)\.([a-z]{2,4})$")


def _split_piece(name):
    """(prefix, index, style, width) for a split-raw piece name, or None.
    style is "n" for numeric pieces and "a" for `split`'s alphabetic ones."""
    m = SPLIT_NUMERIC.match(name)
    if m:
        return m.group(1), int(m.group(2)), "n", len(m.group(2))
    m = SPLIT_ALPHA.match(name)
    if m:
        index = 0
        for ch in m.group(2):
            index = index * 26 + (ord(ch) - 97)
        return m.group(1), index, "a", len(m.group(2))
    return None


def _piece_name(prefix, index, style, width):
    """The name a piece would carry in this set's own numbering."""
    if style == "n":
        return "%s.%0*d" % (prefix, width, index)
    letters = []
    for _ in range(width):
        letters.append(chr(97 + index % 26))
        index //= 26
    return "%s.%s" % (prefix, "".join(reversed(letters)))


def discover_raw_segments(path):
    """The pieces of a split raw set (name.001, name.0000, name.aa, ...) that
    `path` belongs to, in order, and findings about the set. A lone file, or
    one without a piece-shaped extension, is its own set."""
    directory, name = os.path.split(os.path.abspath(path))
    piece = _split_piece(name)
    if not piece:
        return [path], []
    prefix, opened, style, opened_width = piece
    widths = {}
    for sib in os.listdir(directory):
        s = _split_piece(sib)
        if s and s[0] == prefix and s[2] == style and \
                os.path.isfile(os.path.join(directory, sib)):
            widths[s[1]] = s[3]
    if style == "a":
        # `split`'s default suffixes always begin at aa; without that rule any
        # two files differing in their extension would look like one disk.
        if 0 not in widths:
            return [path], []
        first = 0
    else:
        first = 0 if 0 in widths else 1
    run = []
    while first + len(run) in widths:
        run.append(first + len(run))
    # first itself can be absent from widths (e.g. numeric style opened at
    # piece 2 with neither 0 nor 1 present) -- fall back to the opened
    # piece's own width so the "missing piece" finding below can still name
    # it, rather than skipping the finding entirely.
    width = widths.get(first, opened_width)
    findings = []
    if style == "n":
        odd = [n for n in run if widths[n] != width]
        if odd:
            findings.append(
                "Split raw set mixes %d- and %d-digit numbering (%s and %s); "
                "the pieces were joined in numeric order."
                % (width, widths[odd[0]],
                   _piece_name(prefix, first, style, width),
                   _piece_name(prefix, odd[0], style, widths[odd[0]])))
    missing = _piece_name(prefix, first + len(run), style, width)
    beyond = sorted(n for n in widths if n > first + len(run))
    if opened not in run and len(widths) == 1:
        # Nothing beside it is named as another piece, so there is no set to
        # say is incomplete: capture.2024 is as likely a year as a piece.
        return [path], [
            "%s is named like piece %d of a split raw set, but no other "
            "piece is beside it, so it is read as a single image. If it was "
            "part of a set, it starts partway through the disk."
            % (name, opened)]
    if opened not in run:
        return [path], [
            "%s is read on its own: its split raw set is missing %s, so "
            "this piece starts partway through the disk." % (name, missing)]
    if beyond:
        findings.append(
            "Split raw set is missing %s; %s after it %s not read."
            % (missing, ", ".join(
                _piece_name(prefix, n, style, widths[n]) for n in beyond),
               "is" if len(beyond) == 1 else "are"))
    if len(run) == 1:
        return [path], findings
    return [os.path.join(directory, _piece_name(prefix, n, style, widths[n]))
            for n in run], findings


class RawImage:

    MAX_OPEN = 16

    def __init__(self, path, split=True):
        self.path = path
        self.segment_paths, self.findings = \
            discover_raw_segments(path) if split else ([path], [])
        self._starts, self._sizes = [], []
        total = 0
        for p in self.segment_paths:
            self._starts.append(total)
            self._sizes.append(os.path.getsize(p))
            total += self._sizes[-1]
        self.size = total
        # Every piece but the last is cut to the same size; a piece that is
        # not has lost or gained data, and every offset after it is suspect.
        for p, n in zip(self.segment_paths[1:-1], self._sizes[1:-1]):
            if n != self._sizes[0]:
                self.findings.append(
                    "%s is %d bytes where %s is %d; data after it may be at "
                    "the wrong offset." % (os.path.basename(p), n,
                                           os.path.basename(
                                               self.segment_paths[0]),
                                           self._sizes[0]))
        if len(self.segment_paths) > 1 and self._sizes[-1] > self._sizes[0]:
            self.findings.append(
                "%s is larger than the pieces before it; the set may be "
                "damaged." % os.path.basename(self.segment_paths[-1]))
        self._handles = OrderedDict()
        self._fh_for(0)
        self.bytes_per_sector = 512
        self.header = {}
        self.stored_md5 = None
        self.stored_sha1 = None
        self._pos = 0
        self._io_lock = threading.Lock()

    def _fh_for(self, index):
        fh = self._handles.get(index)
        if fh is None:
            fh = open(self.segment_paths[index], "rb")
            self._handles[index] = fh
            while len(self._handles) > self.MAX_OPEN:
                self._handles.popitem(last=False)[1].close()
        else:
            self._handles.move_to_end(index)
        return fh

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        with self._io_lock:
            index = bisect.bisect_right(self._starts, offset) - 1
            while length > 0 and index < len(self.segment_paths):
                within = offset - self._starts[index]
                take = min(length, self._sizes[index] - within)
                if take > 0:
                    fh = self._fh_for(index)
                    fh.seek(within)
                    piece = fh.read(take)
                    out += piece
                    if len(piece) < take:
                        break
                    offset += take
                    length -= take
                index += 1
        return bytes(out)

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = off
        elif whence == io.SEEK_CUR:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos

    def close(self):
        while self._handles:
            self._handles.popitem()[1].close()

    def verify(self, progress=None):
        import hashlib
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, 1 << 20)
            if not d:
                break
            md5.update(d); sha1.update(d)
            pos += len(d)
            if progress:
                progress(pos / self.size)
        return verdict_mod.attach(
            {"computed_md5": md5.hexdigest(), "computed_sha1": sha1.hexdigest(),
             "stored_md5": None, "stored_sha1": None,
             "md5_match": None, "sha1_match": None}, self.findings)

    def info(self):
        return {"format": "Raw / dd",
                "segments": [os.path.basename(p) for p in self.segment_paths],
                "size": self.size, "bytes_per_sector": 512,
                "chunk_size": 1 << 20, "acquisition": {},
                "findings": list(self.findings)}

UNSUPPORTED = (
    (b"cdsaencr", "Encrypted Apple disk image of the kind made before Mac OS "
     "X 10.5",
     "This older encryption is not read. Attach it with hdiutil on a Mac, "
     "read-only, and image the disk that appears."),
    (b"AFF\x00", "Advanced Forensic Format (AFF)",
     "Not implemented. Convert to E01 or raw first."),
    (b"EVF2\x0d\x0a\x81\x00", "EWF2 / Ex01",
     "The version 2 container format is not implemented; version 1 (E01) is. "
     "Convert, or re-acquire as E01."),
    (b"COWD", "Part of a VMware disk (COWD)",
     "This file holds the content of a disk that a small text file beside it "
     "describes. Open that file: it has the same name without \"-delta\"."),
    (vmdk_mod.SE_MAGIC, "Part of a VMware disk (SESPARSE)",
     "This file holds the content of a disk that a small text file beside it "
     "describes. Open that file: it has the same name without "
     "\"-sesparse\"."),
    (b"WithoutFreeSpace", "Parallels disk",
     "Not read. Convert it with qemu-img convert -O raw first."),
    (b"WithouFreSpacExt", "Parallels disk",
     "Not read. Convert it with qemu-img convert -O raw first."),
    (b"QED\x00", "QEMU enhanced disk (QED)",
     "Not read. Convert it with qemu-img convert -O raw first."),
    (b"conectix", "Virtual PC / Hyper-V disk (VHD)",
     "The file starts with a VHD footer, but no valid footer was found at "
     "its end, where the format keeps the authoritative one. It is most "
     "likely a truncated copy of a dynamic or differencing VHD, or damaged "
     "at the end, so the disk cannot be read. Obtain a complete copy."),
    (b"SQLite format 3\x00", "SQLite database",
     "This is a database, not a disk image. Open it from within a "
     "filesystem, where the SQLite viewer will read it."),
    (b"Rar!\x1a\x07", "RAR archive",
     "An archive is not a disk image. Extract it first."),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive",
     "An archive is not a disk image. Extract it first."),
)

class UnsupportedContainer(Exception):

    def __init__(self, fmt, advice):
        super().__init__("%s. %s" % (fmt, advice))
        self.format = fmt
        self.advice = advice

class PasswordNeeded(UnsupportedContainer):
    """An encrypted image, opened without its password or with a wrong one."""

    def __init__(self, wrong=False, fmt=None):
        super().__init__(fmt or ENCRYPTED_IMAGE, _t("ewf.password_wrong") if wrong
                         else _t("ewf.password_needed"))
        self.wrong = wrong


ENCRYPTED_IMAGE = "Encrypted Apple disk image"


def identify_unsupported(head):
    for magic, fmt, advice in UNSUPPORTED:
        if head.startswith(magic):
            return fmt, advice
    return None

def _open_owning(path, fh, head, tail=b"", chain=None, password=None):
    """VDI, QCOW2 and DMG: the reader takes over `fh` and closes it, also
    when it refuses the file."""
    if dmg_mod.looks_like_dmg(tail):
        try:
            return dmg_mod.DmgImage(path, fh)
        except dmg_mod.DmgError as exc:
            raise UnsupportedContainer(_t("ewf.apple_dmg") % exc.message,
                                       exc.advice)
    if vdi_mod.looks_like_vdi(head):
        try:
            return vdi_mod.VdiImage(path, fh, chain)
        except vdi_mod.VdiError as exc:
            raise UnsupportedContainer(_t("ewf.virtualbox_vdi") % exc.message,
                                       exc.advice)
    try:
        return qcow2_mod.Qcow2Image(path, fh, chain, password)
    except qcow2_mod.WrongPassword as exc:
        raise PasswordNeeded(exc.wrong, qcow2_mod.ENCRYPTED)
    except qcow2_mod.QcowError as exc:
        raise UnsupportedContainer(_t("ewf.qemu_qcow2") % exc.message,
                                   exc.advice)

def open_image(path, password=None):
    img = _open_image(path, password)
    if isinstance(img, aff4_mod.Aff4Image) and img.memory:
        # An AFF4 volume a memory imager wrote holds physical memory, not a
        # disk.
        try:
            return mem_mod.Aff4Memory(img)
        except BaseException:
            img.close()
            raise
    _note_later_changes(img, path)
    return img


def _note_later_changes(img, path):
    """A virtual disk with snapshots is several files, and the one with the
    familiar name is the oldest. Say so when others were made from it."""
    if isinstance(img, vmdk_mod.VmdkImage):
        def made(other):
            desc = vmdk_mod.read_descriptor(other)
            return vmdk_mod.has_parent(desc) \
                and vmdk_mod.made_from(desc, img.descriptor) is None
        endings = (".vmdk",)
    elif isinstance(img, vdi_mod.VdiImage):
        def made(other):
            fields = vdi_mod.read_fields(other)
            return fields is not None and fields["type"] == vdi_mod.TYPE_DIFF \
                and fields["parent_uuid"] == img.info_fields["uuid"]
        endings = (".vdi",)
    elif isinstance(img, vhdx_mod.VhdxImage):
        def made(other):
            return img.data_guid in vhdx_mod.parent_ids_of(other)
        endings = (".vhdx", ".avhdx")
    elif isinstance(img, vhd_mod.VhdImage):
        def made(other):
            return vhd_mod.parent_id_of(other) == img.unique_id
        endings = (".vhd", ".avhd")
    elif isinstance(img, qcow2_mod.Qcow2Image):
        def made(other):
            return qcow2_mod.read_backing_name(other) \
                == os.path.basename(path)
        # Backing files are often named after the snapshot made over them.
        endings = ("",)
    else:
        return
    chain_mod.note_children(img, path, endings, made)


def open_disk(path, chain, password=None):
    """A file that another disk reads through: a virtual disk, or a raw one.
    `chain` holds the disks above it, and `password` is what opened those."""
    with open(path, "rb") as fh:
        head = fh.read(128)
        if vdi_mod.looks_like_vdi(head) or qcow2_mod.looks_like_qcow(head):
            return _open_owning(path, os.fdopen(os.dup(fh.fileno()), "rb"),
                                head, chain=chain, password=password)
        if vmdk_mod.looks_like_vmdk(head):
            return vmdk_mod.VmdkImage(
                path, os.fdopen(os.dup(fh.fileno()), "rb"), chain)
    if head[:8] == vhdx_mod.SIGNATURE:
        return vhdx_mod.VhdxImage(path, chain)
    if vhd_mod.looks_like_vhd(path):
        return vhd_mod.VhdImage(path, chain)
    return RawImage(path, split=False)


def _unlock_apple(header, password):
    """The keys of an encrypted Apple image."""
    if password is None:
        raise PasswordNeeded()
    try:
        return header.unlock(password)
    except appleenc_mod.WrongPassword:
        raise PasswordNeeded(wrong=True)


def _encrypted(img, header, keys):
    """Have an image that was decrypted say so, and ask again for the password
    when it is shared (sessions.Registry)."""
    plain = img.info

    def info():
        got = plain()
        got["format"] += ", encrypted (%s)" % header.describe()
        got["encryption"] = header.describe()
        return got

    def require_password(password):
        if _unlock_apple(header, password) != keys:
            raise PasswordNeeded(wrong=True)

    img.info = info
    img.require_password = require_password
    return img


def _open_encrypted(path, fh, password):
    """What an encrypted Apple image holds is another image."""
    try:
        fh.seek(0)
        header = appleenc_mod.open_header(fh)
        keys = _unlock_apple(header, password)
        inner = appleenc_mod.Decrypted(fh, keys, header.block,
                                       header.data_offset,
                                       header.data_size or None)
        inner.seek(0)
        head = inner.read(128)
        inner.seek(max(0, inner.size - dmg_mod.TRAILER))
        tail = inner.read(dmg_mod.TRAILER)
        if dmg_mod.looks_like_dmg(tail):
            img = _open_owning(path, inner, head, tail)
        elif sparse_mod.looks_like_sparseimage(head):
            img = sparse_mod.SparseImage(path, inner)
        elif sparse_mod.looks_like_asif(head):
            img = sparse_mod.AsifImage(path, inner)
        else:
            img = sparse_mod.PlainImage(path, inner)
        if inner.missing:
            img.findings.append(_t("ewf.encrypted_short") % inner.missing)
        return _encrypted(img, header, keys)
    except (appleenc_mod.EncryptionError, sparse_mod.SparseError) as exc:
        fh.close()
        raise UnsupportedContainer("%s: %s" % (ENCRYPTED_IMAGE, exc.message),
                                   exc.advice)
    except BaseException:
        fh.close()
        raise


def _open_image(path, password=None):
    bundle = sparse_mod.bundle_of(path)
    if bundle:
        try:
            img = sparse_mod.SparseBundle(
                bundle, lambda header: _unlock_apple(header, password))
        except (appleenc_mod.EncryptionError, sparse_mod.SparseError) as exc:
            raise UnsupportedContainer(
                "Apple sparse bundle: " + exc.message, exc.advice)
        return _encrypted(img, img._header, img._keys) if img._keys else img
    if aff4_mod.looks_like_aff4(path):
        # AFF4 is a Zip64 container with no magic bytes of its own, so it is
        # matched by extension only; Aff4Image's own parsing then requires
        # the interior AFF4 markers before accepting the file.
        try:
            return aff4_mod.Aff4Image(path, open(path, "rb"))
        except aff4_mod.Aff4Error as exc:
            raise UnsupportedContainer(_t("ewf.advanced_forensic_format") % exc.message,
                                       exc.advice)
    with open(path, "rb") as fh:
        head = fh.read(128)
        # A DMG has no signature at the start; its koly trailer is the last
        # 512 bytes of the file.
        tail = b""
        end = os.fstat(fh.fileno()).st_size
        if end >= dmg_mod.TRAILER:
            fh.seek(end - dmg_mod.TRAILER)
            tail = fh.read(dmg_mod.TRAILER)
        if appleenc_mod.looks_encrypted(head):
            return _open_encrypted(
                path, os.fdopen(os.dup(fh.fileno()), "rb"), password)
        if dmg_mod.looks_like_dmg(tail) or vdi_mod.looks_like_vdi(head) \
                or qcow2_mod.looks_like_qcow(head):
            # These readers take over a duplicate of this handle (and close
            # it, also when they refuse the file) rather than opening the
            # path again; each seeks before every read.
            return _open_owning(path, os.fdopen(os.dup(fh.fileno()), "rb"),
                                head, tail, password=password)
        for looks, reader, name in (
                (sparse_mod.looks_like_sparseimage, sparse_mod.SparseImage,
                 "Apple sparse image"),
                (sparse_mod.looks_like_asif, sparse_mod.AsifImage,
                 "Apple sparse image (ASIF)"),
                (sparse_mod.looks_like_android, sparse_mod.android,
                 "Android sparse image")):
            if looks(head):
                try:
                    return reader(path, os.fdopen(os.dup(fh.fileno()), "rb"))
                except sparse_mod.SparseError as exc:
                    raise UnsupportedContainer(
                        "%s: %s" % (name, exc.message), exc.advice)
        if tail[-8:] == b"cdsaencr":
            # The older form of encryption names itself at the end.
            raise UnsupportedContainer(*identify_unsupported(tail[-8:]))
        if vmdk_mod.looks_like_vmdk(head):
            try:
                return vmdk_mod.VmdkImage(
                    path, os.fdopen(os.dup(fh.fileno()), "rb"))
            except vmdk_mod.VmdkError as exc:
                raise UnsupportedContainer(
                    _t("ewf.vmware_vmdk") % exc.message, exc.advice)
        if mem_mod.is_crash_dump(head) or mem_mod.is_lime(head) \
                or mem_mod.is_hiberfil(path, head):
            try:
                return mem_mod.open_container(
                    path, os.fdopen(os.dup(fh.fileno()), "rb"), head)
            except mem_mod.MemImageError as exc:
                raise UnsupportedContainer(
                    _t("ewf.memory_image") % exc.message.rstrip("."),
                    exc.advice)
    sig = head[:8]
    if sig in (EVF_SIG, LVF_SIG):
        return EwfImage(path)
    if sig == EVF2_SIG:
        try:
            return ewf2_mod.Ewf2Image(path)
        except ewf2_mod.Ewf2Error as exc:
            raise UnsupportedContainer(_t("ewf.ewf2_ex01") % exc.message,
                                       exc.advice)
    if ad1_mod.looks_like_ad1(head):
        try:
            return ad1_mod.Ad1Image(path)
        except ad1_mod.Ad1Error as exc:
            raise UnsupportedContainer(_t("ewf.accessdata_ad1") % exc.message,
                                       exc.advice)
    if sig == vhdx_mod.SIGNATURE:
        try:
            return vhdx_mod.VhdxImage(path)
        except vhdx_mod.VhdxError as exc:
            raise UnsupportedContainer(_t("ewf.hyper_v_vhdx") % exc.message,
                                       exc.advice)
    if vhd_mod.looks_like_vhd(path):
        try:
            return vhd_mod.VhdImage(path)
        except vhd_mod.VhdError as exc:
            raise UnsupportedContainer(_t("ewf.virtual_pc_vhd") % exc.message,
                                       exc.advice)
    known = identify_unsupported(head)
    if known:
        raise UnsupportedContainer(*known)
    raw = RawImage(path)
    reason = mem_mod.raw_memory_reason(path, head, raw)
    if reason:
        return mem_mod.RawMemory(raw, reason)
    return raw

class OffsetReader:

    def __init__(self, source, offset, size, label=""):
        self.source = source
        self.offset = offset
        self.size = size
        self.label = label
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)
        self._pos = 0

    def read_at(self, offset, length):
        # A negative offset is still a positive offset in the image once
        # self.offset is added, so without this it would quietly return bytes
        # from whatever lies before this region and present them as ours.
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        return self.source.read_at(self.offset + offset,
                                   min(length, self.size - offset))

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = off
        elif whence == io.SEEK_CUR:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos
