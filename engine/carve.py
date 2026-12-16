import bisect
import re
import struct
import zlib
from . import entropy as entropy_mod
from . import carvepdf
from . import gifscan
from . import jpegscan

MAX_CARVE = 128 * 1024 * 1024

PROBE = 8 << 20

CATEGORIES = ("images", "documents", "archives", "databases", "email",
              "media", "system", "executables")

BOUNDED = ("structure", "footer")

class SignatureError(ValueError):

    def __init__(self, key, *args):
        ValueError.__init__(self, key)
        self.key = key
        self.args_ = args

class Pattern:

    _TOKEN = re.compile(r'\s+|,|"([^"]*)"|\?\?|(?:0[xX])?([0-9A-Fa-f]{2})')

    def __init__(self, spec):
        if isinstance(spec, (bytes, bytearray)):
            self.items = list(bytes(spec))
        elif isinstance(spec, str):
            self.items = self._parse(spec)
        else:
            self.items = list(spec)
        self.literal = None not in self.items
        if self.literal:
            self.bytes = bytes(self.items)
            self._rx = None
        else:
            self.bytes = None
            self._rx = re.compile(b"".join(
                b"." if b is None else re.escape(bytes([b]))
                for b in self.items), re.DOTALL)

    @classmethod
    def _parse(cls, text):
        items = []
        i = 0
        while i < len(text):
            m = cls._TOKEN.match(text, i)
            if not m or m.end() == i:
                raise SignatureError("bad_byte", text[i:i + 8])
            if m.group(1) is not None:
                try:
                    items.extend(m.group(1).encode("ascii"))
                except UnicodeEncodeError:
                    raise SignatureError("not_ascii", m.group(1))
            elif m.group(0) == "??":
                items.append(None)
            elif m.group(2) is not None:
                items.append(int(m.group(2), 16))
            i = m.end()
        return items

    def __len__(self):
        return len(self.items)

    def find(self, buf, start=0):
        if self.literal:
            return buf.find(self.bytes, start)
        m = self._rx.search(buf, start)
        return m.start() if m else -1

    def rfind(self, buf, start=0):
        if self.literal:
            return buf.rfind(self.bytes, start)
        last, at = -1, start
        while True:
            got = self.find(buf, at)
            if got < 0:
                return last
            last, at = got, got + 1

    def text(self):
        return " ".join("??" if b is None else "%02X" % b for b in self.items)

class Signature:

    def __init__(self, ext, name, header, footer=None, max_size=32 * 1024 * 1024,
                 sizer=None, header_offset=0, strict=False, default_size=None,
                 category="documents", footer_last=False, footer_extra=0,
                 missing_footer=None, stop_at_allocated=True,
                 stop_at_zeros=False, custom=False,
                 header_repeats=False):
        self.ext = ext
        self.name = name
        self.head = Pattern(header)
        self.foot = Pattern(footer) if footer else None
        self.header = self.head.bytes
        self.footer = self.foot.bytes if self.foot else None
        self.max_size = max_size
        self.sizer = sizer
        self.header_offset = header_offset
        self.strict = strict
        self.default_size = default_size or min(max_size, 1 << 20)
        self.category = category
        self.footer_last = footer_last
        self.footer_extra = footer_extra
        self.missing_footer = missing_footer or ("discard" if strict
                                                 else "estimate")
        self.stop_at_allocated = stop_at_allocated
        self.stop_at_zeros = stop_at_zeros
        self.custom = custom
        # The header also opens structures inside one file (a ZIP's local
        # file headers), so a second match is not the start of a new file.
        self.header_repeats = header_repeats

def _size_png(buf):
    if len(buf) < 8:
        return None
    i = 8
    while i + 8 <= len(buf):
        length = struct.unpack(">I", buf[i:i + 4])[0]
        ctype = buf[i + 4:i + 8]
        if length > len(buf):
            return None
        i += 12 + length
        if ctype == b"IEND":
            return i
    return None

def _size_gif(buf):
    if len(buf) < 13:
        return None
    flags = buf[10]
    i = 13
    if flags & 0x80:
        i += 3 * (2 << (flags & 0x07))
    while i < len(buf):
        b = buf[i]
        if b == 0x3B:
            return i + 1
        if b == 0x21:
            i += 2
            while i < len(buf) and buf[i]:
                i += buf[i] + 1
            i += 1
        elif b == 0x2C:
            if i + 10 > len(buf):
                return None
            lf = buf[i + 9]
            i += 10
            if lf & 0x80:
                i += 3 * (2 << (lf & 0x07))
            i += 1
            while i < len(buf) and buf[i]:
                i += buf[i] + 1
            i += 1
        else:
            return None
    return None

def _size_zip(buf):
    # The first end-of-central-directory record whose directory could
    # belong to this archive: it must say the directory starts no later than
    # it actually does (later is a gap between two fragments). A ZIP's local
    # headers repeat its signature, so the probe is not cut at the next one,
    # and a later, unrelated archive's record must not be taken instead.
    end = buf.find(b"PK\x05\x06")
    while 0 <= end and end + 22 <= len(buf):
        cd_size, cd_off = struct.unpack("<II", buf[end + 12:end + 20])
        if 0xFFFFFFFF in (cd_size, cd_off) or cd_off <= end - cd_size:
            comment_len = struct.unpack("<H", buf[end + 20:end + 22])[0]
            if end + 22 + comment_len <= len(buf):
                return end + 22 + comment_len
        end = buf.find(b"PK\x05\x06", end + 1)
    return None

def _size_pdf(buf):
    end = buf.rfind(b"%%EOF")
    if end < 0:
        return None
    tail = buf[end + 5:end + 7]
    return end + 5 + (2 if tail.startswith(b"\r\n") else
                      1 if tail[:1] in (b"\r", b"\n") else 0)

def _size_sqlite(buf):
    if len(buf) < 32:
        return None
    page_size = struct.unpack(">H", buf[16:18])[0]
    page_size = 65536 if page_size == 1 else page_size
    page_count = struct.unpack(">I", buf[28:32])[0]
    if page_size < 512 or page_size & (page_size - 1) or not page_count:
        return None
    size = page_size * page_count
    return size if 0 < size <= len(buf) else None

def _size_bmp(buf):
    if len(buf) < 6:
        return None
    size = struct.unpack("<I", buf[2:6])[0]
    return size if 0 < size <= len(buf) else None

def _size_evtx(buf):
    if len(buf) < 48:
        return None
    chunk_count = struct.unpack("<H", buf[42:44])[0]
    size = 4096 + chunk_count * 65536
    return size if 0 < size <= len(buf) else None

def _size_pe(buf):
    if len(buf) < 0x40:
        return None
    e_lfanew = struct.unpack("<I", buf[0x3C:0x40])[0]
    if e_lfanew + 0x18 > len(buf) or buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    coff = e_lfanew + 4
    n_sections = struct.unpack("<H", buf[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", buf[coff + 16:coff + 18])[0]
    sec_start = coff + 20 + opt_size
    end = 0
    for i in range(n_sections):
        s = sec_start + i * 40
        if s + 40 > len(buf):
            return None
        raw_size, raw_ptr = struct.unpack("<II", buf[s + 16:s + 24])
        end = max(end, raw_ptr + raw_size)
    return end if 0 < end <= len(buf) else None

def _size_jpeg(buf):
    if len(buf) < 4:
        return None
    i = 2
    n = len(buf)
    while i + 4 <= n:
        if buf[i] != 0xFF:
            i += 1
            continue
        marker = buf[i + 1]
        if marker == 0xD8:
            # A second start-of-image outside any segment: this image ended
            # early and another begins (an EXIF thumbnail sits inside APP1,
            # which is skipped whole).
            return None
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if marker == 0xD9:
            return i + 2
        if marker == 0xFF:
            i += 1
            continue
        if i + 4 > n:
            break
        seg_len = struct.unpack(">H", buf[i + 2:i + 4])[0]
        if seg_len < 2:
            return None
        i += 2 + seg_len
        if marker == 0xDA:
            while i + 1 < n:
                if buf[i] == 0xFF and buf[i + 1] not in (0x00,) and \
                        not (0xD0 <= buf[i + 1] <= 0xD7):
                    break
                i += 1
    return None

def _size_regf(buf):
    if len(buf) < 0x30:
        return None
    data = struct.unpack("<I", buf[0x28:0x2C])[0]
    if not data or data % 4096:
        return None
    return 4096 + data

def _size_7z(buf):
    if len(buf) < 32:
        return None
    crc = struct.unpack("<I", buf[8:12])[0]
    if zlib.crc32(buf[12:32]) & 0xFFFFFFFF != crc:
        return None
    off, size = struct.unpack("<QQ", buf[12:28])
    total = 32 + off + size
    return total if size else None

def _size_prefetch(buf):
    if len(buf) < 16:
        return None
    size = struct.unpack("<I", buf[12:16])[0]
    return size if size >= 0x54 else None

def _size_riff(buf):
    if len(buf) < 12:
        return None
    size = struct.unpack("<I", buf[4:8])[0]
    return size + 8 + (size & 1) if size >= 4 else None

def _size_pst(buf):
    if len(buf) < 0xC0:
        return None
    ver = struct.unpack("<H", buf[10:12])[0]
    if ver in (14, 15):
        size = struct.unpack("<I", buf[0xA8:0xAC])[0]
    elif ver >= 23:
        size = struct.unpack("<Q", buf[0xB8:0xC0])[0]
    else:
        return None
    return size if size >= 0x200 else None

OLE_FREE = 0xFFFFFFFF

def _size_ole(buf):
    # The file ends after the last sector its allocation table uses. The
    # table's own sectors are listed in the header (and, past 109 of them, in
    # a chain of DIFAT sectors); every one must lie inside the probe.
    if len(buf) < 512 or buf[28:30] != b"\xfe\xff":
        return None
    shift = struct.unpack("<H", buf[30:32])[0]
    if shift not in (9, 12):
        return None
    ss = 1 << shift
    n_fat, = struct.unpack("<I", buf[44:48])
    difat_next, n_difat = struct.unpack("<II", buf[68:76])
    if not n_fat or n_fat * ss > len(buf):
        return None

    def sector(n):
        at = (n + 1) * ss
        return buf[at:at + ss] if at + ss <= len(buf) else None

    fat = list(struct.unpack("<109I", buf[76:76 + 436]))
    seen = 0
    while difat_next not in (OLE_FREE, 0xFFFFFFFE) and seen <= n_difat:
        block = sector(difat_next)
        if block is None:
            return None
        ids = struct.unpack("<%dI" % (ss // 4), block)
        fat.extend(ids[:-1])
        difat_next = ids[-1]
        seen += 1
    fat = fat[:n_fat]
    if len(fat) < n_fat:
        return None
    last = -1
    per = ss // 4
    table = []
    for sid in fat:
        block = sector(sid)
        if block is None:
            return None
        table.extend(struct.unpack("<%dI" % per, block))
    # The table marks its own sectors as table sectors (FATSECT); a file
    # whose sectors are not where its header says (a fragment, an ext2
    # indirect block in the middle) fails this and is not sized.
    if any(sid >= len(table) or table[sid] != 0xFFFFFFFD for sid in fat):
        return None
    for j in range(len(table) - 1, -1, -1):
        if table[j] != OLE_FREE:
            last = j
            break
    size = (last + 2) * ss
    return size if 0 <= last and size <= len(buf) else None

ASF_HEADER = b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c"
ASF_FILE_PROPERTIES = (b"\xa1\xdc\xab\x8c\x47\xa9\xcf\x11"
                       b"\x8e\xe4\x00\xc0\x0c\x20\x53\x65")

def _size_asf(buf):
    # The File Properties object inside the header states the file size.
    if len(buf) < 30:
        return None
    header_size, count = struct.unpack("<QI", buf[16:28])
    i = 30
    for _ in range(min(count, 1024)):
        if i + 24 > min(len(buf), header_size):
            return None
        size, = struct.unpack("<Q", buf[i + 16:i + 24])
        if size < 24:
            return None
        if buf[i:i + 16] == ASF_FILE_PROPERTIES and i + 48 <= len(buf):
            total, = struct.unpack("<Q", buf[i + 40:i + 48])
            return total if total >= header_size else None
        i += size
    return None

_BOXES = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid",
          b"meta", b"pdin", b"moof", b"mfra", b"styp", b"sidx", b"udta",
          b"pnot", b"PICT", b"prfl", b"junk"}

def _size_isobmff(buf):
    i, seen_media = 0, False
    while i + 8 <= len(buf):
        size = struct.unpack(">I", buf[i:i + 4])[0]
        kind = buf[i + 4:i + 8]
        if kind not in _BOXES:
            break
        if size == 1:
            if i + 16 > len(buf):
                return None
            size = struct.unpack(">Q", buf[i + 8:i + 16])[0]
        if size < 8:
            return None
        seen_media = seen_media or kind in (b"moov", b"mdat", b"moof", b"meta")
        i += size
    return i if seen_media and i > 8 else None

SIGNATURES = [
    Signature("jpg", "JPEG image", b"\xFF\xD8\xFF", b"\xFF\xD9",
              sizer=_size_jpeg, strict=True, category="images"),
    Signature("png", "PNG image", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82",
              sizer=_size_png, strict=True, category="images"),
    Signature("gif", "GIF image", b"GIF89a", b"\x00\x3B", sizer=_size_gif,
              strict=True, category="images"),
    Signature("gif", "GIF image", b"GIF87a", b"\x00\x3B", sizer=_size_gif,
              strict=True, category="images"),
    Signature("bmp", "Bitmap image", b"BM", sizer=_size_bmp, max_size=64 << 20,
              strict=True, category="images"),
    Signature("tif", "TIFF image", b"II*\x00", max_size=64 << 20,
              default_size=4 << 20, category="images"),
    Signature("tif", "TIFF image", b"MM\x00*", max_size=64 << 20,
              default_size=4 << 20, category="images"),
    Signature("webp", "WebP image", '"RIFF" ?? ?? ?? ?? "WEBP"',
              sizer=_size_riff, max_size=64 << 20, category="images"),
    Signature("pdf", "PDF document", b"%PDF-", b"%%EOF", sizer=_size_pdf,
              max_size=64 << 20, strict=True, category="documents"),
    Signature("doc", "OLE compound file (DOC, XLS, PPT, MSG)",
              b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", sizer=_size_ole,
              max_size=64 << 20,
              default_size=4 << 20, category="documents"),
    Signature("rtf", "Rich text", b"{\\rtf", b"}", max_size=16 << 20,
              category="documents"),
    Signature("zip", "ZIP / OOXML container", b"PK\x03\x04", sizer=_size_zip,
              max_size=64 << 20, strict=True, category="archives",
              header_repeats=True),
    Signature("gz", "gzip archive", b"\x1f\x8b\x08", max_size=64 << 20,
              default_size=4 << 20, category="archives"),
    Signature("rar", "RAR archive", b"Rar!\x1a\x07", max_size=64 << 20,
              default_size=4 << 20, category="archives"),
    Signature("7z", "7-Zip archive", b"7z\xbc\xaf\x27\x1c", sizer=_size_7z,
              max_size=128 << 20, default_size=4 << 20, category="archives"),
    Signature("sqlite", "SQLite database", b"SQLite format 3\x00",
              sizer=_size_sqlite, max_size=64 << 20, strict=True,
              category="databases"),
    Signature("eml", "MIME message", b"Received: from", max_size=32 << 20,
              default_size=256 << 10, category="email"),
    Signature("pst", "Outlook data file (PST, OST)", b"!BDN", sizer=_size_pst,
              max_size=MAX_CARVE, default_size=16 << 20, category="email"),
    Signature("mp4", "MP4 / QuickTime / HEIC", b"ftyp", header_offset=4,
              sizer=_size_isobmff, max_size=MAX_CARVE, default_size=8 << 20,
              category="media"),
    Signature("mov", "QuickTime movie (no ftyp)",
              '?? ?? ?? ?? "moov" ?? ?? ?? ?? "mvhd"', sizer=_size_isobmff,
              max_size=MAX_CARVE, strict=True, category="media"),
    Signature("wmv", "Windows Media (ASF, WMV, WMA)", ASF_HEADER,
              sizer=_size_asf, max_size=MAX_CARVE, strict=True,
              category="media"),
    Signature("wav", "WAV audio", '"RIFF" ?? ?? ?? ?? "WAVE"', sizer=_size_riff,
              max_size=MAX_CARVE, category="media"),
    Signature("avi", "AVI video", '"RIFF" ?? ?? ?? ?? "AVI "', sizer=_size_riff,
              max_size=MAX_CARVE, category="media"),
    Signature("evtx", "Windows event log", b"ElfFile\x00", sizer=_size_evtx,
              max_size=64 << 20, strict=True, category="system"),
    Signature("reg", "Registry hive", b"regf", sizer=_size_regf,
              max_size=MAX_CARVE, default_size=4 << 20, category="system"),
    Signature("lnk", "Windows shortcut",
              b"\x4c\x00\x00\x00\x01\x14\x02\x00", max_size=64 << 10,
              default_size=8 << 10, category="system"),
    Signature("pf", "Prefetch (uncompressed)", b"\x11\x00\x00\x00SCCA",
              sizer=_size_prefetch, max_size=8 << 20, default_size=256 << 10,
              category="system"),
    Signature("pf", "Prefetch (uncompressed)", b"\x17\x00\x00\x00SCCA",
              sizer=_size_prefetch, max_size=8 << 20, default_size=256 << 10,
              category="system"),
    Signature("pf", "Prefetch (uncompressed)", b"\x1a\x00\x00\x00SCCA",
              sizer=_size_prefetch, max_size=8 << 20, default_size=256 << 10,
              category="system"),
    Signature("plist", "Binary property list", b"bplist00", max_size=16 << 20,
              default_size=1 << 20, category="system"),
    Signature("exe", "PE executable", b"MZ", sizer=_size_pe, max_size=64 << 20,
              strict=True, category="executables"),
]

# Sizers that would run on into a later file given more than the probe up to
# the next header: the PDF sizer takes the last %%EOF it sees.
CUT_SIZERS = (_size_pdf,)

def catalogue():
    out, by_ext = [], {}
    for sig in SIGNATURES:
        row = by_ext.get(sig.ext)
        if row is None:
            row = by_ext[sig.ext] = {
                "ext": sig.ext, "name": sig.name, "category": sig.category,
                "headers": [], "length": "estimate"}
            out.append(row)
        head = sig.head.text()
        if sig.header_offset:
            head = "@%d: %s" % (sig.header_offset, head)
        row["headers"].append(head)
        how = ("structure" if sig.sizer else
               "footer" if sig.foot else "estimate")
        rank = ("estimate", "footer", "structure")
        if rank.index(how) > rank.index(row["length"]):
            row["length"] = how
    order = {c: i for i, c in enumerate(CATEGORIES)}
    out.sort(key=lambda r: order.get(r["category"], len(order)))
    return out

CUSTOM_LIMITS = {
    "name": 60, "ext": 10, "pattern": 64, "header_offset": 4096,
    "footer_extra": 65536, "min_size": 512, "max_size": MAX_CARVE,
    "count": 50,
}
_EXT = re.compile(r"^[A-Za-z0-9]{1,10}$")
_ID = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

def _int(value, key, lo, hi):
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise SignatureError(key, lo, hi)
    if isinstance(value, float) and value != n or not lo <= n <= hi:
        raise SignatureError(key, lo, hi)
    return n

def custom_signature(spec):
    if not isinstance(spec, dict):
        raise SignatureError("not_a_signature")
    name = str(spec.get("name") or "").strip()
    if not name or len(name) > CUSTOM_LIMITS["name"] or \
            any(ord(c) < 32 for c in name):
        raise SignatureError("bad_name", CUSTOM_LIMITS["name"])
    ext = str(spec.get("ext") or "").strip().lstrip(".")
    if not _EXT.match(ext):
        raise SignatureError("bad_ext", CUSTOM_LIMITS["ext"])
    ext = ext.lower()

    head = Pattern(str(spec.get("header") or ""))
    if len(head) > CUSTOM_LIMITS["pattern"]:
        raise SignatureError("header_too_long", CUSTOM_LIMITS["pattern"])
    if sum(1 for b in head.items if b is not None) < 2:
        raise SignatureError("header_too_short")
    if head.items[0] is None:
        raise SignatureError("header_starts_wild")

    foot = None
    footer_text = str(spec.get("footer") or "").strip()
    if footer_text:
        foot = Pattern(footer_text)
        if len(foot) > CUSTOM_LIMITS["pattern"]:
            raise SignatureError("footer_too_long", CUSTOM_LIMITS["pattern"])
        if foot.items[0] is None or foot.items[-1] is None:
            raise SignatureError("footer_ends_wild")

    header_offset = _int(spec.get("header_offset", 0), "bad_header_offset",
                         0, CUSTOM_LIMITS["header_offset"])
    footer_extra = _int(spec.get("footer_extra", 0), "bad_footer_extra",
                        0, CUSTOM_LIMITS["footer_extra"])
    max_size = _int(spec.get("max_size", 1 << 20), "bad_max_size",
                    CUSTOM_LIMITS["min_size"], CUSTOM_LIMITS["max_size"])
    footer_mode = spec.get("footer_mode", "first")
    if footer_mode not in ("first", "last"):
        raise SignatureError("bad_choice", "footer_mode")
    missing = spec.get("missing_footer", "discard")
    if missing not in ("discard", "estimate"):
        raise SignatureError("bad_choice", "missing_footer")

    canon = {
        "name": name, "ext": ext, "header": head.text(),
        "header_offset": header_offset,
        "footer": foot.text() if foot else "",
        "footer_mode": footer_mode, "footer_extra": footer_extra,
        "missing_footer": missing, "max_size": max_size,
        "stop_at_allocated": bool(spec.get("stop_at_allocated", True)),
        "stop_at_zeros": bool(spec.get("stop_at_zeros", False)),
    }
    sid = spec.get("id")
    if sid is not None:
        if not isinstance(sid, str) or not _ID.match(sid):
            raise SignatureError("bad_id")
        canon["id"] = sid
    if "on" in spec:
        canon["on"] = bool(spec["on"])

    sig = Signature(ext, name, head.items, foot.items if foot else None,
                    max_size=max_size, header_offset=header_offset,
                    default_size=max_size, category="custom",
                    footer_last=footer_mode == "last",
                    footer_extra=footer_extra, missing_footer=missing,
                    stop_at_allocated=canon["stop_at_allocated"],
                    stop_at_zeros=canon["stop_at_zeros"], custom=True)
    return sig, canon

def signatures_for(extensions=None, custom=None):
    sigs = [s for s in SIGNATURES
            if extensions is None or s.ext in extensions]
    canon = []
    for spec in custom or []:
        sig, c = custom_signature(spec)
        sigs.append(sig)
        canon.append(c)
    return sigs, canon

def _merge(intervals):
    if not intervals:
        return []
    intervals = sorted(intervals)
    out = [list(intervals[0])]
    for s, e in intervals[1:]:
        if s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out

def _excluded(pos, merged):
    lo, hi = 0, len(merged)
    while lo < hi:
        mid = (lo + hi) // 2
        s, e = merged[mid]
        if pos < s:
            hi = mid
        elif pos >= e:
            lo = mid + 1
        else:
            return True
    return False

def _next_excluded_index(pos, merged):
    lo, hi = 0, len(merged)
    while lo < hi:
        mid = (lo + hi) // 2
        if merged[mid][0] <= pos:
            lo = mid + 1
        else:
            hi = mid
    return lo if lo < len(merged) else None

def _next_excluded(pos, merged):
    i = _next_excluded_index(pos, merged)
    return merged[i][0] if i is not None else None

def _gaps_within(lo, hi, merged):
    """The excluded (allocated) extents strictly inside (lo, hi), in order,
    or None if there are none or one of them runs into either end."""
    if not merged:
        return None
    i = _next_excluded_index(lo, merged)
    out = []
    while i is not None and i < len(merged) and merged[i][0] < hi:
        gap = merged[i]
        if gap[0] <= lo or gap[1] >= hi:
            return None
        out.append(gap)
        i += 1
    return out or None

def _split_around_allocated(sig, abs_pos, length, merged):
    """Splits a footer-confirmed hit around the allocated extents that fall
    between its header and footer. Bytes in an allocated extent belong to a
    live file, so they cannot be part of this deleted one: the reconstructed
    file skips them instead of having them spliced into its middle. Returns
    [[offset, length], ...] for each fragment, or None if there is no such
    extent, there would be more than GAP_MAX_FRAGMENTS fragments, or the
    first or last piece is too small to hold the header or footer it must
    carry."""
    gaps = _gaps_within(abs_pos, abs_pos + length, merged)
    if gaps is None or len(gaps) + 1 > GAP_MAX_FRAGMENTS:
        return None
    frags, at = [], abs_pos
    for g0, g1 in gaps:
        frags.append([at, g0 - at])
        at = g1
    frags.append([at, abs_pos + length - at])
    if frags[0][1] < sig.header_offset + len(sig.head) or \
            frags[-1][1] < len(sig.foot):
        return None
    return frags

def _cut(segments, a, b):
    """Removes bytes [a, b) of the file that segments ([[offset, length],
    ...] in the source, read in order) reassemble, and returns the new
    segments."""
    out, pos = [], 0
    for off, n in segments:
        s0, s1 = pos, pos + n
        if s0 < a:
            out.append([off, min(s1, a) - s0])
        if s1 > b:
            keep = max(s0, b)
            out.append([off + keep - s0, s1 - keep])
        pos = s1
    return [seg for seg in out if seg[1] > 0]

# Gap carving in unallocated space: when the bytes between a header and its
# end marker (less any allocated extents already skipped) do not form a
# valid file, search for the gaps whose removal makes them valid, one at a
# time from the front: each gap is placed where it makes the chunk or member
# it breaks check out, and the search goes on from the next one that does
# not. Only types whose structure carries checksums are attempted, so a
# split is accepted on CRC matches rather than on a guess.
GAP_SEARCH_LIMIT = PROBE          # only hits up to this size are searched
GAP_STEP_BUDGET = 50000           # break points tried per PNG hit
GAP_ZIP_MAX_ENTRY = 64 << 20      # largest ZIP member inflated to check it
GAP_INFLATE_BUDGET = 256 << 20    # compressed bytes inflated per ZIP hit
GAP_INFLATE_WINDOW = 512          # break points kept to retry, per member
GAP_MAX_FRAGMENTS = 8             # most fragments a hit is rejoined from

def _view(data, e1, gap, a, b):
    """Bytes [a, b) of data with data[e1:e1 + gap] removed."""
    if b <= e1:
        return data[a:b]
    if a >= e1:
        return data[a + gap:b + gap]
    return data[a:e1] + data[e1 + gap:b + gap]

def _png_walk(buf, pos, end):
    """Walks CRC-checked PNG chunks from pos. Returns (True, end) if they
    run to an IEND chunk ending exactly at end, otherwise (False, offset of
    the first chunk that does not check out)."""
    while pos + 12 <= end:
        length = struct.unpack(">I", buf[pos:pos + 4])[0]
        nxt = pos + 12 + length
        if nxt > end:
            return False, pos
        stored = struct.unpack(">I", buf[nxt - 4:nxt])[0]
        if zlib.crc32(buf[pos + 4:nxt - 4]) & 0xFFFFFFFF != stored:
            return False, pos
        if buf[pos + 4:pos + 8] == b"IEND":
            return nxt == end, pos
        pos = nxt
    return False, pos

def _png_chunk_ok(data, e1, gap, s, n):
    """Whether the chunk at s checks out once data[e1:e1 + gap] is removed
    (n is the length after removal)."""
    head = _view(data, e1, gap, s, s + 8)
    if len(head) < 8 or not head[4:8].isalpha():
        return False
    cend = s + 12 + struct.unpack(">I", head[:4])[0]
    if cend > n:
        return False
    chunk = _view(data, e1, gap, s + 4, cend)
    return zlib.crc32(chunk[:-4]) & 0xFFFFFFFF == \
        struct.unpack(">I", chunk[-4:])[0]

def _png_breaks(data, s, phase, sector, steps):
    """Yields (e1, gap): a sector-aligned break e1 and gap size for which
    removing data[e1:e1 + gap] makes the chunk at s, the first one that does
    not check out, agree with its CRC. Every chunk before s checked out, so
    the break is at or after s and before the end of the chunk at s. Only
    one break inside that chunk is considered."""
    n = len(data)
    first = s + (-(phase + s) % sector)
    # Break inside the chunk's header: at most one sector boundary there,
    # so try every gap with the header read through the gap.
    if first < s + 8:
        e1 = first
        for gap in range(sector, n - e1 - 12 + 1, sector):
            steps[0] -= 1
            if steps[0] < 0:
                return
            head = _view(data, e1, gap, s, s + 8)
            if not head[4:8].isalpha():
                continue
            cend = s + 12 + struct.unpack(">I", head[:4])[0]
            vn = n - gap
            if cend > vn or (cend != vn and not _view(
                    data, e1, gap, cend + 4, cend + 8).isalpha()):
                continue
            if _png_chunk_ok(data, e1, gap, s, vn):
                yield e1, gap
        first += sector
    if s + 8 > n or not data[s + 4:s + 8].isalpha():
        return
    cend = s + 12 + struct.unpack(">I", data[s:s + 4])[0]
    if cend > n:
        return
    # Break inside the chunk body: where the chunk ends after the gap, the
    # next chunk header (or the end of the file) must follow. That depends
    # only on the gap size, which leaves few gaps to try the break points
    # for, each checked against the chunk's CRC.
    stored_at = cend - 4
    points = list(range(first, cend, sector))
    body_points = [e for e in points if e <= stored_at]
    late_points = [e for e in points if e > stored_at]
    for gap in range(sector, n - cend + 1, sector):
        vn = n - gap
        if cend != vn and not data[cend + gap + 4:cend + gap + 8].isalpha():
            continue
        # A break inside the 4-byte CRC itself: at most one point.
        for e1 in late_points:
            if _png_chunk_ok(data, e1, gap, s, vn):
                yield e1, gap
        want = struct.unpack(">I", data[stored_at + gap:cend + gap])[0]
        for e1 in _crc_breaks(data, s + 4, body_points, gap, stored_at,
                              want, steps):
            yield e1, gap
        if steps[0] < 0:
            return

def _png_split(data, phase, sector, confirm=False):
    """The gaps whose removal makes every chunk CRC agree and the chunks run
    to IEND at the end: [] if data is already a valid PNG, a list of
    (e1, gap) to remove in turn (each in the coordinates left by the ones
    before it), or None if no such set of gaps is found."""
    ok, s = _png_walk(data, 8, len(data))
    if ok:
        return []
    return _png_search(data, s, phase, sector, GAP_MAX_FRAGMENTS - 1)

def _png_search(data, s, phase, sector, depth):
    # Each gap is placed only once the chunk it breaks agrees with its CRC,
    # so a wrong guess fails at that chunk; the search goes on from the
    # next chunk that does not check out. Removing whole sectors keeps the
    # later break points on the same sector phase.
    if depth <= 0:
        return None
    steps = [GAP_STEP_BUDGET]
    for e1, gap in _png_breaks(data, s, phase, sector, steps):
        rest = data[:e1] + data[e1 + gap:]
        ok, s2 = _png_walk(rest, s, len(rest))
        if ok:
            return [(e1, gap)]
        if s2 > s:
            more = _png_search(rest, s2, phase, sector, depth - 1)
            if more is not None:
                return [(e1, gap)] + more
    return None

def _crc_breaks(data, lo, points, gap, hi, want, steps):
    """Yields each break point e1 (from points, all in [lo, hi], ascending)
    for which the CRC-32 of data[lo:e1] + data[e1 + gap:hi + gap] is want.
    Walks the points from last to first carrying the CRC of the bytes after
    the break, and the operator that shifts a CRC across that many bytes,
    so each point costs a fixed amount of work rather than a pass over the
    rest of the region. steps is a one-item budget list, decremented."""
    if not points:
        return
    prefix, crc, prev = [], zlib.crc32(data[lo:points[0]]), points[0]
    for e1 in points:
        crc = zlib.crc32(data[prev:e1], crc)
        prev = e1
        prefix.append(crc)
    tail_end, suffix, shift = hi + gap, 0, _gf2_identity()
    for idx in range(len(points) - 1, -1, -1):
        steps[0] -= 1
        if steps[0] < 0:
            return
        e1 = points[idx]
        block = data[e1 + gap:tail_end]
        tail_end = e1 + gap
        suffix ^= _gf2_apply(shift, zlib.crc32(block))
        shift = _gf2_compose(shift, _zeros_shift(len(block)))
        if suffix ^ _gf2_apply(shift, prefix[idx]) == want:
            yield e1

# CRC-32 is affine in its starting value: crc32(B, c) == crc32(B, 0) ^
# L(c), where L is a linear map on 32-bit values that depends only on
# len(B). These keep L as the images of the 32 unit vectors.

def _gf2_apply(mat, vec):
    out, i = 0, 0
    while vec:
        if vec & 1:
            out ^= mat[i]
        vec >>= 1
        i += 1
    return out

def _gf2_compose(a, b):
    return [_gf2_apply(a, col) for col in b]

def _gf2_identity():
    return [1 << i for i in range(32)]

_ZEROS_SHIFT = {}

def _zeros_shift(length):
    mat = _ZEROS_SHIFT.get(length)
    if mat is None:
        zeros = bytes(length)
        base = zlib.crc32(zeros)
        mat = [zlib.crc32(zeros, 1 << i) ^ base for i in range(32)]
        if len(_ZEROS_SHIFT) < 64:
            _ZEROS_SHIFT[length] = mat
    return mat

def _zip_member_ok(buf, at, entry):
    """Checks one ZIP member whose local header starts at `at` in buf by
    inflating it and comparing the CRC the central directory records."""
    flags, method, crc, csize, usize = entry[1:]
    if buf[at:at + 4] != b"PK\x03\x04" or at + 30 > len(buf):
        return False
    nlen, elen = struct.unpack("<HH", buf[at + 26:at + 30])
    start = at + 30 + nlen + elen
    comp = buf[start:start + csize]
    if len(comp) != csize:
        return False
    if method == 0:
        out = comp
    elif method == 8:
        try:
            out = zlib.decompressobj(-15).decompress(comp, usize + 1)
        except zlib.error:
            return False
    else:
        return False
    return len(out) == usize and zlib.crc32(out) & 0xFFFFFFFF == crc

def _inflate_breaks(data, start, points, gap, end, usize, want, budget):
    """Yields break points e1 for which the raw deflate stream
    data[start:e1] + data[e1 + gap:end + gap] inflates to exactly usize
    bytes with CRC-32 want. The stream is first inflated straight through,
    gap included: it inflates cleanly up to the break, and usually fails
    soon after it, once the gap's unrelated bytes are read as deflate data.
    So the points just before that failure are tried first, latest first,
    each from a saved copy of the inflater. budget is a one-item list of
    compressed bytes that may be fed."""
    if not points:
        return
    d = zlib.decompressobj(-15)
    got, crc, pos = 0, 0, start
    saved = []
    step = points[1] - points[0] if len(points) > 1 else 512
    stop = min(len(data), end + gap)
    marks = list(points)
    m = points[-1] + step
    while m < stop:
        marks.append(m)
        m += step
    marks.append(stop)
    for i, m in enumerate(marks):
        if m > pos:
            budget[0] -= m - pos
            if budget[0] < 0:
                return
            try:
                out = d.decompress(data[pos:m], usize + 1 - got)
            except zlib.error:
                break
            pos = m
            got += len(out)
            crc = zlib.crc32(out, crc)
            if d.unconsumed_tail or got > usize:
                break
        if i < len(points):
            saved.append((m, d.copy(), got, crc))
            if len(saved) > GAP_INFLATE_WINDOW:
                saved.pop(0)
        if d.eof:
            break
    for e1, state, n, k in reversed(saved):
        c, p = state.copy(), e1 + gap
        ok = True
        while p < end + gap:
            piece = data[p:min(p + 8192, end + gap)]
            budget[0] -= len(piece)
            if budget[0] < 0:
                return
            p += len(piece)
            try:
                out = c.decompress(piece, usize + 1 - n)
            except zlib.error:
                ok = False
                break
            n += len(out)
            k = zlib.crc32(out, k)
            if c.unconsumed_tail or n > usize:
                ok = False
                break
        if ok and c.eof and n == usize and k & 0xFFFFFFFF == want:
            yield e1

def _zip_member_breaks(data, entry, lo, hi, phase, sector, gap, steps,
                       inflate):
    """Break points in [lo, hi] at which splicing out the gap makes the
    member whose local header is at entry[0] check out."""
    at = entry[0]
    flags, method, crc, csize, usize = entry[1:]
    first = lo + (-(phase + lo) % sector)
    points = list(range(first, hi + 1, sector))
    nlen, elen = struct.unpack("<HH", data[at + 26:at + 30])
    start = at + 30 + nlen + elen
    # A break inside the local header itself: few points, checked whole.
    for e1 in [e for e in points if e < start]:
        if _zip_member_ok(data[:e1] + data[e1 + gap:], at, entry):
            yield e1
    body = [e for e in points if start <= e <= start + csize]
    if method == 0:
        for e1 in _crc_breaks(data, start, body, gap, start + csize, crc,
                              steps):
            yield e1
    elif method == 8:
        for e1 in _inflate_breaks(data, start, body, gap, start + csize,
                                  usize, crc, inflate):
            yield e1
    # A break after the member's data and before the next header leaves
    # the member intact; the whole-archive check below decides it.
    for e1 in [e for e in points if e > start + csize]:
        yield e1

def _zip_split(data, phase, sector, confirm=False):
    """The gaps whose removal puts every local header where the central
    directory says and makes every member's CRC agree: [] if data needs no
    gap removed (and, with confirm, every member's CRC agrees as it is), a
    list of (e1, gap) to remove in turn, or None."""
    n = len(data)
    eocd = data.rfind(b"PK\x05\x06", max(0, n - 22 - 0xFFFF))
    if eocd < 0 or eocd + 22 > n:
        return None
    count, cd_size, cd_off = struct.unpack("<HII", data[eocd + 10:eocd + 20])
    if 0xFFFFFFFF in (cd_size, cd_off) or count == 0xFFFF:
        return None                       # ZIP64: not attempted
    cd_at = eocd - cd_size
    total = cd_at - cd_off
    # The central directory records where it should start; if it actually
    # starts later, that difference is the size of all the gaps together.
    if total == 0 and not confirm:
        return []
    if total < 0 or total % sector:
        return None
    entries, p = [], cd_at
    for _ in range(count):
        if data[p:p + 4] != b"PK\x01\x02" or p + 46 > eocd:
            return None
        flags, method = struct.unpack("<HH", data[p + 8:p + 12])
        crc, csize, usize = struct.unpack("<III", data[p + 16:p + 28])
        nlen, elen, clen = struct.unpack("<HHH", data[p + 28:p + 34])
        lho = struct.unpack("<I", data[p + 42:p + 46])[0]
        if flags & 1 or usize > GAP_ZIP_MAX_ENTRY or lho >= cd_off:
            return None                   # encrypted, huge or inconsistent
        entries.append((lho, flags, method, crc, csize, usize))
        p += 46 + nlen + elen + clen
    if not entries:
        return None
    entries.sort()
    if total == 0:
        return [] if _zip_all_ok(data, entries, GAP_INFLATE_BUDGET) else None
    return _zip_search(data, entries, cd_off, total, 0, phase, sector,
                       GAP_MAX_FRAGMENTS - 1, [GAP_INFLATE_BUDGET])

def _zip_next_break(data, entries, rem, i, budget):
    """Index k such that the first break falls in member k - 1 (or after
    it, before member k's local header or the central directory), checking
    members from i on; None if every member and the central directory are
    already where they belong."""
    lfh = b"PK\x03\x04"
    for k in range(i, len(entries)):
        at, method = entries[k][0], entries[k][2]
        if data[at:at + 4] != lfh:
            return k
        if method in (0, 8):
            budget[0] -= entries[k][4]
            if budget[0] < 0 or not _zip_member_ok(data, at, entries[k]):
                return k + 1
    return len(entries) if rem else None

def _zip_search(data, entries, cd_off, rem, i, phase, sector, depth, budget):
    # rem is the total size of the gaps still in data. Members are checked
    # in order; at the first that is out of place or fails its CRC, the gap
    # before the next member's local header is sized by where that header
    # turns up, and placed where the broken member checks out.
    k = _zip_next_break(data, entries, rem, i, budget)
    if k is None:
        return []
    if k == 0 or depth <= 0 or budget[0] < 0:
        return None
    m = len(entries)
    if k < m:
        at = entries[k][0]
        sizes = [g for g in range(sector, rem + 1, sector)
                 if data[at + g:at + g + 4] == b"PK\x03\x04"]
        hi = at
    else:
        sizes, hi = [rem], cd_off
    entry = entries[k - 1]
    for gap in sizes:
        for e1 in _zip_member_breaks(data, entry, entry[0] + 4, hi, phase,
                                     sector, gap, [GAP_STEP_BUDGET], budget):
            rest = data[:e1] + data[e1 + gap:]
            if not _zip_member_ok(rest, entry[0], entry):
                continue
            if gap == rem:
                if _zip_all_ok(rest, entries, budget=GAP_INFLATE_BUDGET):
                    return [(e1, gap)]
                continue
            more = _zip_search(rest, entries, cd_off, rem - gap, k, phase,
                               sector, depth - 1, budget)
            if more is not None:
                return [(e1, gap)] + more
            if budget[0] < 0:
                return None
    return None

def _zip_all_ok(buf, entries, budget):
    """Every member's local header is where the central directory says,
    and every stored or deflated member's CRC agrees."""
    for entry in entries:
        at, method = entry[0], entry[2]
        if buf[at:at + 4] != b"PK\x03\x04":
            return False
        if method in (0, 8):
            budget -= entry[4]
            if budget < 0 or not _zip_member_ok(buf, at, entry):
                return False
    return True

_GAP_RESOLVERS = {"png": ("png_crc", _png_split),
                  "zip": ("zip_crc", _zip_split),
                  "pdf": ("pdf_xref", carvepdf.pdf_split)}

def _gap_carve(source, sig, segments, sector, align_base):
    """Checks a header-to-end-marker span of a checksummed type, read from
    segments ([[offset, length], ...]: the whole span, or the pieces left
    once allocated extents are skipped), and looks for the unallocated gaps
    whose removal makes the file's own CRCs agree. Returns (segments,
    check, gaps_removed): the segments the file is rejoined from and how
    many gaps the search removed, or None if no CRC confirms a reassembly.
    With nothing removed, segments are returned unchanged, so that a split
    around allocated extents is reported as confirmed."""
    found = _GAP_RESOLVERS.get(sig.ext)
    total = sum(n for _, n in segments)
    if found is None or total > GAP_SEARCH_LIMIT:
        return None
    # Skipping an extent that is not a whole number of sectors would move
    # the sector boundaries the search places breaks on.
    for (o1, n1), (o2, _) in zip(segments, segments[1:]):
        if (o2 - o1 - n1) % sector:
            return None
    check, resolver = found
    data = b"".join(source.read_at(o, n) for o, n in segments)
    if len(data) != total:
        return None
    try:
        cuts = resolver(data, (segments[0][0] - align_base) % sector, sector,
                        confirm=len(segments) > 1)
    except (struct.error, ValueError, IndexError):
        return None
    if cuts is None or len(segments) + len(cuts) > GAP_MAX_FRAGMENTS:
        return None
    for e1, gap in cuts:
        segments = _cut(segments, e1, e1 + gap)
    return segments, check, len(cuts)

# -- JPEG and GIF rejoining ---------------------------------------------------
#
# A JPEG or GIF has no checksum, and its compressed data is forgiving: a
# JPEG decoder that loses its place finds it again within a few codes, a
# run of zero bytes decodes as blocks, and a GIF's LZW codes take almost any
# bits once its table is full. So decoding alone cannot say where a gap
# starts or ends, and a search that tries many places for one finds wrong
# reassemblies that decode. A gap is therefore rejoined only where it is
# plain to see:
#
#   * the gap starts at the first sector that cannot be compressed image
#     data (empty, text, mostly zeros, another file's header -- the tests of
#     _sector_not_image), no later than where decoding stopped fitting, and
#     the data decodes cleanly up to it;
#   * its last sector cannot be image data either, and the sector after it
#     can;
#   * with the gap out, the data decodes (engine/jpegscan.py,
#     engine/gifscan.py) on to the end: for a JPEG, the end-of-image marker
#     exactly when the picture's last block is complete, with every restart
#     marker in place; for a GIF, the trailer, with every picture's LZW
#     codes valid and coming to exactly its pixel count;
#   * of all the ways to rejoin it like that, exactly one works, and no
#     sector of the result is one that cannot be image data.
#
# Even so, a JPEG rejoined this way is not reported as confirmed (see
# _OPEN_RESOLVERS). A gap made of other pictures' data is not rejoined: the
# photo is carved as it was before (a partial file, if its end is not
# reached). The end of
# the file is wherever decoding finds it, so the search runs over the whole
# probe rather than up to a footer.
#
# What a sector of another file of the same type starts with: compressed
# image data never does.
_OWN = {"jpg": b"\xff\xd8\xff", "gif": b"GIF8"}
GAP_OPEN_BUDGET = 8 << 20     # compressed bytes decoded per JPEG/GIF hit


def _jpeg_split(data, phase, sector, budget=None):
    """(cuts, end) for a JPEG starting at data[0]: the (e1, gap) to remove
    in turn ([] when it decodes as it is) and where the file ends once they
    are removed; None if there is not exactly one reassembly that decodes
    to its end marker under the rules above."""
    scan = jpegscan.parse(data)
    if scan is None:
        return None
    budget = budget or [GAP_OPEN_BUDGET]
    res, pos, cps = jpegscan.run(data, scan, scan.initial(), budget, sector)
    return _open_rejoin(data, scan.start, phase, sector, budget, res, pos,
                        _jpeg_follow(scan, [scan.initial()] + cps, sector),
                        _OWN["jpg"], jpegscan)


def _jpeg_follow(scan, cps, step):
    """For _open_rejoin: decodes data up to a break e1 from the nearest
    saved state, and returns a function that decodes the data rejoined
    after the break from the last MCU boundary before it -- or None if the
    data does not decode cleanly up to the break."""
    def follow(data, e1, budget):
        i = bisect.bisect_right([c[0] for c in cps], e1) - 1
        if i < 0:
            return None
        res, _, fine = jpegscan.run(data[:e1], scan, cps[i], budget, 1)
        if res != jpegscan.SHORT:
            return None
        states = cps[:i + 1] + [c for c in fine if c[0] <= e1]

        def resume(rest):
            res, p, more = jpegscan.run(rest, scan, states[-1], budget,
                                        step)
            return res, p, _jpeg_follow(scan, states + more, step)
        return resume
    return follow


def _gif_split(data, phase, sector, budget=None):
    """As _jpeg_split, for a GIF: its blocks and LZW codes are followed by
    engine/gifscan.py."""
    if len(data) < 13:
        return None
    lo = 13 + (3 * (2 << (data[10] & 7)) if data[10] & 0x80 else 0)
    budget = budget or [GAP_OPEN_BUDGET]
    res, pos = gifscan.check(data, budget)
    return _open_rejoin(data, lo, phase, sector, budget, res, pos,
                        _gif_follow, _OWN["gif"], gifscan)


def _gif_follow(data, e1, budget):
    # GIFs are small: each rejoined candidate is checked from the start.
    if gifscan.check(data[:e1], budget)[0] != gifscan.SHORT:
        return None

    def resume(rest):
        res, p = gifscan.check(rest, budget)
        return res, p, _gif_follow
    return resume


def _open_rejoin(data, lo, phase, sector, budget, res, pos, follow, own,
                 mod):
    if res == mod.END:
        if _bad_sector(data, lo, pos, phase, sector, own) is None:
            return [], pos
        return None
    if res != mod.ERROR:
        return None
    found = []
    cache = {}

    def not_image(at):
        # Sectors of data as read, by offset; the searches below look at
        # the same sectors again through each candidate's cuts.
        got = cache.get(at)
        if got is None:
            got = cache[at] = bool(_sector_not_image(data[at:at + sector],
                                                     own))
        return got
    _open_search(data, lo, lo, pos, phase, sector, GAP_MAX_FRAGMENTS - 1,
                 budget, [], 0, found, follow, not_image, mod)
    if len(found) != 1 or budget[0] < 0:
        return None
    return found[0]


def _bad_sector(data, lo, hi, phase, sector, own):
    """First sector boundary b at or after lo whose whole sector lies
    before hi and cannot be compressed image data, or None."""
    b = lo + (-(phase + lo) % sector)
    while b + sector <= min(hi, len(data)):
        if _sector_not_image(data[b:b + sector], own):
            return b
        b += sector
    return None


# A decoder notices bad data at or after the point it starts, give or take
# the GIF sub-block (up to 256 bytes) it was reading.
GAP_OPEN_SLACK = 256


def _open_search(data, lo, start, err, phase, sector, depth, budget, cuts,
                 shift, found, follow, not_image, mod):
    """Adds to found each (cuts, end) that rejoins data under the rules
    above. data decodes cleanly from lo to at least start, and stops
    fitting at err; shift is how far data from start on lies before where
    it was read (not_image takes offsets as read). Stops early once two
    reassemblies are found (the answer is then ambiguous) or the budget
    runs out."""
    if depth <= 0 or len(found) > 1 or budget[0] < 0:
        return
    n = len(data)
    e1 = start + (-(phase + start) % sector)
    while e1 + sector <= n and not not_image(e1 + shift):
        e1 += sector
    # The gap must start where the data stopped fitting, not later.
    if e1 + sector > n or e1 > err + GAP_OPEN_SLACK:
        return
    resume = follow(data, e1, budget)
    if resume is None or budget[0] < 0:
        return
    r = e1 + sector
    while r + sector <= n:
        if not not_image(r - sector + shift) or not_image(r + shift):
            r += sector
            continue
        # Every candidate costs at least a sector, so that a probe full of
        # them runs out of budget rather than time.
        budget[0] -= sector
        rest = data[:e1] + data[r:]
        budget[0] -= len(rest) >> 6       # the copy, at memcpy speed
        res, p, follow2 = resume(rest)
        if budget[0] < 0:
            return
        done = cuts + [(e1, r - e1)]
        if res == mod.END:
            if _bad_sector(rest, lo, p, phase, sector,
                           _OWN["jpg" if mod is jpegscan else "gif"]) is None:
                found.append((done, p))
        elif res == mod.ERROR and p > e1:
            _open_search(rest, lo, e1, p, phase, sector, depth - 1, budget,
                         done, shift + r - e1, found, follow2, not_image,
                         mod)
        if len(found) > 1:
            return
        r += sector

# (check, resolver, whether the check confirms a rejoin). A JPEG's does
# not: in tests with real camera photos, about one in a hundred blocks of
# another photo from the same camera, put where a photo's own block was
# lost, decoded to the end marker with every block in place (the decoder
# finds its place again, and the same tables read both). So a JPEG rejoined
# across unallocated gaps is reported as checked by decoding, not confirmed:
# the picture shows whether it is right.
_OPEN_RESOLVERS = {"jpg": ("jpeg_decode", _jpeg_split, False),
                   "gif": ("gif_lzw", _gif_split, True)}


def _open_suspect(source, sig, abs_pos, length, method, sector, align_base):
    """Whether a JPEG or GIF hit may run across a gap: its structure could
    not be followed to the end (or only to an end marker), or a sector in
    the span it was given cannot be image data."""
    if method in ("none", "footer"):
        return True
    if method != "structure" or not length or length > GAP_SEARCH_LIMIT:
        return False
    buf = source.read_at(abs_pos, length)
    if sig.ext == "jpg":
        scan = jpegscan.parse(buf)
        if scan is None:
            return False
        lo = scan.start
    else:
        lo = 13
    return _bad_sector(buf, lo, len(buf), (abs_pos - align_base) % sector,
                       sector, _OWN[sig.ext]) is not None


def _open_carve(source, sig, abs_pos, end, merged, sector, align_base):
    """For a JPEG or GIF: reads up to GAP_SEARCH_LIMIT bytes from its
    header, skipping allocated extents, and looks for the unallocated gaps
    whose removal makes it decode to its end. Returns (segments, check,
    gaps_removed) as _gap_carve does, or None."""
    check, resolver, _ = _OPEN_RESOLVERS[sig.ext]
    cap = min(sig.max_size, end - abs_pos, GAP_SEARCH_LIMIT)
    segments, at, left = [], abs_pos, cap
    i = _next_excluded_index(abs_pos, merged) if merged else None
    while left > 0:
        stop = merged[i][0] if i is not None and i < len(merged) else None
        if stop is None or stop - at >= left:
            segments.append([at, left])
            break
        if stop > at:
            segments.append([at, stop - at])
            left -= stop - at
        # Skipping an extent that is not a whole number of sectors would
        # move the sector boundaries the search places breaks on.
        if (merged[i][1] - merged[i][0]) % sector:
            break
        at = merged[i][1]
        i += 1
    data = b"".join(source.read_at(o, n) for o, n in segments)
    total = sum(n for _, n in segments)
    if len(data) < total:
        segments = _cut(segments, len(data), total)
    try:
        found = resolver(data, (abs_pos - align_base) % sector, sector)
    except (struct.error, ValueError, IndexError):
        return None
    if found is None:
        return None
    cuts, length = found
    for e1, gap in cuts:
        segments = _cut(segments, e1, e1 + gap)
    segments = _cut(segments, length, cap + 1)
    if not segments or len(segments) > GAP_MAX_FRAGMENTS:
        return None
    return segments, check, len(cuts)


def _first_empty_sector(buf, size):
    zero = bytes(size)
    i = size
    while True:
        j = buf.find(zero, i)
        if j < 0:
            return None
        k = -(-j // size) * size
        if k + size <= len(buf) and buf[k:k + size] == zero:
            return k
        i = max(j + 1, k + 1)

# -- partial files ---------------------------------------------------------------
#
# A photo whose end was overwritten, or that ends at the edge of the image,
# has no end marker and no complete structure, so the sizers above refuse it.
# What is left of it is still evidence: the start of the picture decodes. A
# partial hit keeps only the part that is checked to still be the file --
# headers that parse, then image data up to the first sector that is not
# image data -- and is marked as partial with the reason it stops there.
# Nothing is added to it: a viewer shows the rest of the picture as missing.

# Reasons a partial file stops, as hit["partial"]["reason"].
PARTIAL_REASONS = ("next_header", "other_file", "empty_sector",
                   "not_image_data", "checksum", "allocated", "end_of_data",
                   "limit")

_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t\n\r"

def _partial_headers():
    # Headers of at least 4 known bytes at offset 0: a shorter one (MZ, BM)
    # turns up at the start of a sector of compressed data too often.
    out = []
    for s in SIGNATURES:
        items = s.head.items
        known = items[:items.index(None)] if None in items else items
        if s.header_offset == 0 and len(known) >= 4:
            out.append(bytes(known))
    out.append(b"\xff\xd8\xff")     # a JPEG, the likeliest file to follow
    return tuple(sorted(set(out)))

_PARTIAL_HEADERS = _partial_headers()

def _sector_not_image(sec, own):
    """Why a whole sector inside a photo's compressed data cannot be part of
    it, or None. Every test is one compressed image data would fail only by
    an extreme fluke: one byte value throughout, another file's header at
    its start, plain text, or a quarter of it zero bytes."""
    if sec.count(sec[:1]) == len(sec):
        return "empty_sector"
    if sec.startswith(own):
        return "next_header"
    if sec.startswith(_PARTIAL_HEADERS):
        return "other_file"
    if len(sec.translate(None, _PRINTABLE)) <= len(sec) // 20:
        return "not_image_data"
    if sec.count(0) * 4 > len(sec):
        return "not_image_data"
    return None

def _first_bad_sector(buf, start, sector, own):
    """First sector boundary at or after start whose sector is not image
    data, with the reason; (len(buf), None) when every whole sector is."""
    k = -(-start // sector) * sector
    while k + sector <= len(buf):
        why = _sector_not_image(buf[k:k + sector], own)
        if why:
            return k, why
        k += sector
    return len(buf), None

_JPEG_SEGMENTS = {0xC4, 0xCC, 0xDB, 0xDD, 0xFE} | set(range(0xE0, 0xF0))
_JPEG_SOF = set(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}

def _jpeg_walk(buf, i, end, frame, restart):
    """Walk a JPEG's marker segments from i to the end of the next
    start-of-scan header. Returns (that offset, restart interval), or None
    unless every segment parses and the frame and scan headers have sane
    layouts. frame says whether a frame header was already seen."""
    while i + 4 <= end:
        if buf[i] != 0xFF:
            return None
        marker = buf[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        seg = struct.unpack(">H", buf[i + 2:i + 4])[0]
        if seg < 2 or i + 2 + seg > end:
            return None
        body = buf[i + 4:i + 2 + seg]
        if marker in _JPEG_SOF:
            if frame or seg < 8:
                return None
            comps = body[5]
            width = struct.unpack(">H", body[3:5])[0]
            if not 1 <= comps <= 4 or seg != 8 + 3 * comps or not width:
                return None
            frame = True
        elif marker == 0xDA:
            if not frame or seg < 6:
                return None
            comps = body[0]
            if not 1 <= comps <= 4 or seg != 6 + 2 * comps:
                return None
            return i + 2 + seg, restart
        elif marker == 0xDD:
            if seg != 4:
                return None
            restart = struct.unpack(">H", body)[0]
        elif marker not in _JPEG_SEGMENTS:
            return None
        i += 2 + seg
    return None

def _partial_jpeg(buf, sector):
    """(length, reason) of what survives of a JPEG with no end marker;
    reason None when it runs clean to the end of buf.

    The headers must parse; then the compressed data is followed to the
    first sector that cannot be part of it, the first byte pair that cannot
    be in it (a marker out of place, restart markers out of sequence) or the
    point where its next restart marker was due and never came."""
    got = _jpeg_walk(buf, 2, len(buf), False, 0)
    if got is None:
        return None
    scan, restart = got
    limit, why = _first_bad_sector(buf, scan, sector, b"\xff\xd8\xff")
    i, rst, last_rst, max_gap = scan, 0, scan, 0
    bad = None
    while True:
        j = buf.find(b"\xff", i, limit)
        if j < 0 or j + 1 >= limit:
            break
        m = buf[j + 1]
        if m == 0x00:
            i = j + 2
        elif m == 0xFF:
            i = j + 1
        elif 0xD0 <= m <= 0xD7:
            if restart and m - 0xD0 != rst:
                bad = j
                break
            rst = (rst + 1) % 8
            max_gap = max(max_gap, j - last_rst)
            last_rst = i = j + 2
        elif m in _JPEG_SEGMENTS or m == 0xDA:
            # Tables and the next scan of a progressive image: a chain of
            # whole segments ending in a scan header.
            got = _jpeg_walk(buf, j, limit, True, restart)
            if got is None:
                bad = j
                break
            i, restart = got
            rst, last_rst, max_gap = 0, i, 0
        elif m == 0xD9:
            return None          # it ends here: not a partial file
        else:
            bad = j
            break
    if bad is not None:
        # The data stopped being this photo's at a sector boundary at or
        # before the bad pair.
        limit, why = bad // sector * sector, "not_image_data"
    if restart and max_gap and limit - last_rst > 2 * max_gap + sector:
        # Intervals vary with the detail in the picture; twice the longest
        # one so far is allowed before the data is taken to be another's.
        due = -(-(last_rst + 2 * max_gap) // sector) * sector
        if due < limit:
            limit, why = due, "not_image_data"
    if limit <= scan:
        return None
    return limit, why

def _partial_png(buf, sector):
    """(length, reason) of what survives of a PNG with no IEND: every chunk
    from IHDR on whose CRC checks, with at least one IDAT among them; reason
    None when the next chunk runs past the end of buf."""
    if len(buf) < 33 or buf[12:16] != b"IHDR":
        return None
    i, idat, short = 8, False, False
    while i + 12 <= len(buf):
        length = struct.unpack(">I", buf[i:i + 4])[0]
        end = i + 12 + length
        ctype = buf[i + 4:i + 8]
        if not ctype.isalpha() or (i == 8) != (ctype == b"IHDR"):
            break
        if end > len(buf):
            short = True
            break
        stored = struct.unpack(">I", buf[end - 4:end])[0]
        if zlib.crc32(buf[i + 4:end - 4]) & 0xFFFFFFFF != stored:
            break
        if ctype == b"IEND":
            return None
        idat = idat or ctype == b"IDAT"
        i = end
    else:
        short = True
    if not idat:
        return None
    if short:
        return i, None
    k = -(-i // sector) * sector
    why = _sector_not_image(buf[k:k + sector], b"\x89PNG") \
        if k + sector <= len(buf) else None
    if why not in ("next_header", "other_file", "empty_sector"):
        why = "checksum"
    return i, why

_PARTIAL = {"jpg": _partial_jpeg, "png": _partial_png}
# Headers are checked in the first 256 KiB: a JPEG's segments before its
# image data are at most a few 64 KiB blocks.
_PARTIAL_HEAD = 256 << 10
_PARTIAL_HEAD_OK = {
    "jpg": lambda b: _jpeg_walk(b, 2, len(b), False, 0) is not None,
    "png": lambda b: len(b) >= 33 and b[12:16] == b"IHDR",
}

def _partial_length(source, sig, abs_pos, end, merged, sector):
    """For a photo the sizers refused: (length, reason) of the part of it
    that survives, or None."""
    fn = _PARTIAL.get(sig.ext)
    if fn is None or sig.custom:
        return None
    cap = min(sig.max_size, end - abs_pos, MAX_CARVE, PROBE)
    stop = "end_of_data" if abs_pos + cap >= end else "limit"
    if merged:
        nxt = _next_excluded(abs_pos, merged)
        if nxt is not None and nxt - abs_pos <= cap:
            cap, stop = nxt - abs_pos, "allocated"
    if cap <= 0:
        return None
    # Most headers that reach here are noise: check the photo's own headers
    # before reading up to 8 MB of what follows them.
    head = source.read_at(abs_pos, min(cap, _PARTIAL_HEAD))
    if not _PARTIAL_HEAD_OK[sig.ext](head):
        return None
    buf = head if len(head) >= cap else source.read_at(abs_pos, cap)
    if len(buf) < cap:
        stop = "end_of_data"
    got = fn(buf, sector)
    if got is None or got[0] <= 0:
        return None
    return got[0], got[1] or stop

def carve(source, start=0, end=None, extensions=None, exclude=None,
          alignment=512, align_base=0, window=8 << 20, progress=None,
          max_hits=20000, verify_entropy=True, signatures=None,
          partial=True):
    end = end if end is not None else source.size
    sigs = signatures if signatures is not None else [
        s for s in SIGNATURES if extensions is None or s.ext in extensions]
    merged = _merge(exclude or [])
    sector = alignment if alignment > 1 else 512
    results = []
    searched_heads = []
    pos = start
    total = max(1, end - start)
    overlap = max(4096, max([len(s.head) + s.header_offset for s in sigs] or [0]))

    while pos < end and len(results) < max_hits:
        buf = source.read_at(pos, min(window, end - pos))
        if not buf:
            break
        last = pos + len(buf) >= end
        limit = len(buf) if last else max(1, len(buf) - overlap)
        for sig in sigs:
            i = 0
            while True:
                i = sig.head.find(buf, i)
                if i < 0 or i >= limit:
                    break
                abs_pos = pos + i - sig.header_offset
                i += 1
                if abs_pos < start or abs_pos >= end or abs_pos < 0:
                    continue
                if alignment > 1 and (abs_pos - align_base) % alignment:
                    continue
                if merged and _excluded(abs_pos, merged):
                    continue
                length, method = _determine_length(
                    source, sig, abs_pos, end, merged=merged, sector=sector)
                fragments, split_by, verified_by = None, None, None
                if method == "footer" and merged:
                    fragments = _split_around_allocated(sig, abs_pos, length,
                                                        merged)
                    split_by = "allocated_extent" if fragments else None
                if method in BOUNDED:
                    found = _gap_carve(source, sig,
                                       fragments or [[abs_pos, length]],
                                       sector, align_base)
                    if found:
                        segments, verified_by, removed = found
                        if removed:
                            fragments, split_by = segments, verified_by
                        elif not fragments:
                            verified_by = None
                if sig.ext in _OPEN_RESOLVERS and not sig.custom and \
                        not verified_by and not any(
                            a <= abs_pos < b for a, b in searched_heads) \
                        and _open_suspect(source, sig, abs_pos, length,
                                          method, sector, align_base):
                    found = _open_carve(source, sig, abs_pos, end, merged,
                                        sector, align_base)
                    if found:
                        segments, check, removed = found
                        length = segments[-1][0] + segments[-1][1] - abs_pos
                        method = "structure"
                        searched_heads.append((abs_pos, abs_pos +
                                               segments[0][1]))
                        if len(segments) > 1:
                            fragments = segments
                            split_by = check if removed else "allocated_extent"
                            if _OPEN_RESOLVERS[sig.ext][2]:
                                verified_by = check
                        else:
                            fragments, split_by = None, None
                stopped = None
                if partial and sig.ext in _PARTIAL and fragments is None \
                        and method in ("none", "footer"):
                    # No structure to size it, or a footer reached only
                    # through data that cannot be this file's: keep the
                    # part that is checked to be the file.
                    got = _partial_length(source, sig, abs_pos, end, merged,
                                          sector)
                    if got and (not length or got[0] < length):
                        (length, stopped), method = got, "partial"
                        searched_heads.append((abs_pos, abs_pos + length))
                # A second start-of-image inside the part of a photo already
                # searched (some cameras write one after the EXIF block) is
                # the same picture: it is not searched for gaps again.
                del searched_heads[:-64]
                if not length:
                    continue
                head_len = fragments[0][1] if fragments else length
                head = source.read_at(abs_pos, min(512, head_len))
                hit = {
                    "offset": abs_pos, "length": length, "ext": sig.ext,
                    "type": sig.name,
                    "method": method,
                    "bounded": method in BOUNDED,
                    "aligned": alignment > 1,
                    "entropy": round(entropy_mod.of(head), 3) if verify_entropy else None,
                    "id": "carve:%d:%s" % (abs_pos, sig.ext),
                }
                if fragments:
                    gaps = [{"offset": a[0] + a[1], "length": b[0] - a[0] - a[1]}
                            for a, b in zip(fragments, fragments[1:])]
                    hit["fragments"] = fragments
                    hit["split_by"] = split_by
                    hit["gaps"] = gaps
                    if len(gaps) == 1:
                        hit["gap"] = gaps[0]
                    if verified_by:
                        hit["verified_by"] = verified_by
                if stopped:
                    hit["partial"] = {"reason": stopped}
                if sig.custom:
                    hit["custom"] = True
                    hit["id"] = "carve:%d:%s:custom" % (abs_pos, sig.ext)
                results.append(hit)
                if len(results) >= max_hits:
                    break
            if len(results) >= max_hits:
                break
        if pos + len(buf) >= end:
            pos = end
        else:
            pos += max(1, len(buf) - overlap)
        if progress:
            progress(min(1.0, (pos - start) / total), results)

    results.sort(key=lambda r: (r["offset"], -r["length"]))
    return _dedupe(results)

def _determine_length(source, sig, abs_pos, end, merged=None, sector=512):
    cap = min(sig.max_size, end - abs_pos, MAX_CARVE)
    if cap <= 0:
        return 0, "none"

    probe_cache = []

    def read_probe():
        if not probe_cache:
            buf = source.read_at(abs_pos, min(cap, PROBE))
            nxt = (-1 if sig.header_repeats
                   else sig.head.find(buf, sig.header_offset + 1))
            nxt = nxt - sig.header_offset if nxt >= 0 else -1
            if nxt > 0:
                probe_cache.append((buf[:nxt], True))
            else:
                probe_cache.append((buf, False))
            probe_cache.append(buf)
        return probe_cache[0]

    if sig.sizer:
        probe, cut = read_probe()
        tries = [probe]
        if cut and sig.sizer not in CUT_SIZERS:
            # The header can recur inside a file (an EXIF thumbnail, "BM" in
            # pixels), so a structure walk that fails before the next header
            # is tried again over the whole probe.
            tries.append(probe_cache[1])
        n = None
        for buf in tries:
            try:
                n = sig.sizer(buf)
            except Exception:
                n = None
            if n:
                break
        if n and 0 < n <= cap:
            return n, "structure"
    if sig.foot:
        probe, _ = read_probe()
        after = sig.header_offset + len(sig.head)
        at = (sig.foot.rfind(probe, after) if sig.footer_last
              else sig.foot.find(probe, after))
        if at > 0:
            n = min(at + len(sig.foot) + sig.footer_extra, cap)
            return n, "footer"
        if sig.missing_footer == "discard" or sig.strict:
            return 0, "none"
    if sig.strict:
        return 0, "none"
    return _estimate(source, sig, abs_pos, cap, read_probe, merged, sector)

def _estimate(source, sig, abs_pos, cap, read_probe, merged, sector):
    bounds = [(min(cap, sig.default_size), "limit")]
    probe, cut = read_probe()
    if cut:
        bounds.append((len(probe), "next_header"))
    if merged and sig.stop_at_allocated:
        nxt = _next_excluded(abs_pos, merged)
        if nxt is not None:
            bounds.append((nxt - abs_pos, "allocated"))
    if sig.stop_at_zeros:
        z = _first_empty_sector(probe, sector)
        if z is not None:
            bounds.append((z, "empty_sector"))
    rank = ("next_header", "allocated", "empty_sector", "limit")
    n, method = min(bounds, key=lambda b: (b[0], rank.index(b[1])))
    return (n, method) if n > 0 else (0, "none")

def _within(r, prev):
    """Whether hit r lies inside the bytes prev is made of: inside its span
    and, if prev is rejoined from fragments, each piece of r inside one of
    them rather than in the unrelated data of a gap between them."""
    lo, hi = r["offset"], r["offset"] + r["length"]
    if not (prev["offset"] <= lo and hi <= prev["offset"] + prev["length"]):
        return False
    frags = prev.get("fragments")
    if not frags:
        return True
    # A rejoined hit inside a rejoined one (a second start-of-image in a
    # photo's header, rejoined across the same gap) is inside it when each
    # of its pieces is.
    return all(any(o <= a and a + m <= o + n for o, n in frags)
               for a, m in r.get("fragments") or [[lo, hi - lo]])

def _dedupe(results):
    out = []
    for r in results:
        contained = False
        for prev in reversed(out[-64:]):
            # A partial file holds only data checked to be its own, so a
            # partial hit inside it is part of it. A whole file inside it
            # (its thumbnail) stays listed: it may be the only complete
            # picture left.
            if not (prev.get("bounded") or
                    (prev.get("partial") and r.get("partial"))):
                continue
            if prev["length"] > r["length"] and _within(r, prev):
                contained = True
                break
        if not contained:
            out.append(r)
    return out
