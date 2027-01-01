import bisect
import re
import struct
import zlib
from . import entropy as entropy_mod
from . import carvegap
from . import carvepdf
from . import carvewalk
from . import gifscan
from . import jpegscan

# A length above this is only taken from a header that holds up to a second
# look (carvewalk.length_is_sure).
LARGE = 128 << 20

PROBE = 8 << 20
# Most files listed by one carve. More are found on a disk in use when the
# space its files occupy is carved too.
MAX_HITS = 100000

CATEGORIES = ("images", "documents", "archives", "databases", "email",
              "media", "system", "executables")

BOUNDED = ("structure", "frames", "footer")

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
            runs = [(m.start(), m.end()) for m in re.finditer(
                b"\1+", bytes(b is not None for b in self.items))]
            a, b = max(runs, key=lambda r: r[1] - r[0], default=(0, 0))
            self._anchor = a, bytes(self.items[a:b])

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
        # Search for the longest run of fixed bytes: a pattern that opens with
        # "any byte" is otherwise tried at every byte there is.
        at, run = self._anchor
        i = buf.find(run, start + at)
        while i >= 0:
            if self._rx.match(buf, i - at):
                return i - at
            i = buf.find(run, i + 1)
        return -1

    def at(self, buf, i):
        if self.literal:
            return buf.startswith(self.bytes, i)
        return self._rx.match(buf, i) is not None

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

    # max_size bounds an end that is a guess, and a custom signature's. A file
    # whose own structure shows how long it is has no limit but the
    # examiner's (carve's max_size).
    def __init__(self, ext, name, header, footer=None, max_size=32 * 1024 * 1024,
                 sizer=None, header_offset=0, strict=False, default_size=None,
                 category="documents", footer_last=False, footer_extra=0,
                 missing_footer=None, stop_at_allocated=True,
                 stop_at_zeros=False, custom=False,
                 header_repeats=False, walk=None, starts=None,
                 beyond=None):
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
        # walk: reads the file to its end (engine/carvewalk.py). A strict
        # type it does not take for one is not listed. starts: a cheap look
        # at what follows a header too short to go by.
        # beyond: the same for a file that is longer than PROBE.
        self.walk = walk
        self.beyond = beyond
        self.starts = starts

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
    # it actually does (later is a gap between two fragments), and must not
    # be that of another archive stored in this one or lying in its gap. A
    # ZIP's local
    # headers repeat its signature, so the probe is not cut at the next one,
    # and a later, unrelated archive's record must not be taken instead.
    end, left = buf.find(b"PK\x05\x06"), GAP_ZIP_DIRECTORY
    while 0 <= end and end + 22 <= len(buf):
        count, cd_size, cd_off = struct.unpack("<HII", buf[end + 10:end + 20])
        left -= count
        if 0xFFFFFFFF in (cd_size, cd_off) or (cd_off <= end - cd_size and (
                left < 0 or not _zip_not_ours(buf, end))):
            comment_len = struct.unpack("<H", buf[end + 20:end + 22])[0]
            if end + 22 + comment_len <= len(buf):
                return end + 22 + comment_len
        end = buf.find(b"PK\x05\x06", end + 1)
    return None

_PDF_END = re.compile(rb"startxref\s+(\d{1,20})\s*$")
_PDF_TABLE = re.compile(rb"xref|\d+\s+\d+\s+obj")


class _Ends:
    """Ends of ZIPs and PDFs, noted while the data is searched for headers,
    for files whose end lies further on than the first look at them reaches.
    Each end says where in its file the directory or table is, and with that
    which header it belongs to."""

    def __init__(self, source, end):
        self.source, self.end = source, end
        self.zips = {}
        self.pdf_ends, self.pdf_starts = {}, set()
        self.sorted = None

    def note(self, pos, buf, zips, pdfs):
        i = buf.find(b"PK\x05\x06") if zips else -1
        while 0 <= i <= len(buf) - 22:
            size, off, comment = struct.unpack("<IIH", buf[i + 12:i + 22])
            at = pos + i
            if i >= 76 and \
                    buf[i - 20:i - 16] == b"PK\x06\x07" and \
                    buf[i - 76:i - 72] == b"PK\x06\x06":
                size, off = struct.unpack("<QQ", buf[i - 36:i - 20])
                at -= 76
            if off and size:
                self.zips.setdefault(at - size - off,
                                     (at - size, pos + i + 22 + comment))
            i = buf.find(b"PK\x05\x06", i + 1)
        i = buf.find(b"%%EOF") if pdfs else -1
        while i >= 0:
            m = _PDF_END.search(buf[max(0, i - 48):i])
            if m:
                self.pdf_ends[pos + i] = int(m.group(1))
            i = buf.find(b"%%EOF", i + 1)

    def zip(self, start):
        found = self.zips.get(start)
        if found and found[1] <= self.end and \
                self.source.read_at(found[0], 4) == b"PK\x01\x02":
            return found[1] - start
        return None

    def pdf(self, start, sector=512):
        """To the last end whose table lies where it says, before the next PDF
        and not long after the one before it."""
        if self.sorted is None:
            self.sorted = (sorted(self.pdf_ends), sorted(self.pdf_starts))
        ends, starts = self.sorted
        stop, last = self.end, None
        for s in starts[bisect.bisect_right(starts, start):]:
            # One inside the file (an attachment) does not start on a sector.
            if (s - start) % sector == 0:
                stop = s
                break
        for at in ends[bisect.bisect_right(ends, start):]:
            if at >= stop or last is not None and at - last > PROBE:
                break
            if self.fits(start, at):
                last = at
        if last is None:
            return None
        tail = self.source.read_at(last + 5, 2)
        return last + 5 - start + (2 if tail == b"\r\n" else
                                   1 if tail[:1] in (b"\r", b"\n") else 0)

    def fits(self, start, at):
        off = self.pdf_ends.get(at, 0)
        # Some writers are a few bytes out.
        return 0 < off < at - start and bool(_PDF_TABLE.search(
            self.source.read_at(start + max(0, off - 8), 48)))

    def only_first(self, start, length):
        return any(self.pdf_ends.get(start + length - 5 - n) == 0
                   for n in range(3))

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
    return page_size * page_count

def _size_bmp(buf):
    # "BM" is two letters: what follows must be a bitmap's header too.
    if len(buf) < 30:
        return None
    size, _, pixels, header = struct.unpack("<IIII", buf[2:18])
    if header not in (12, 16, 40, 52, 56, 64, 108, 124):
        return None
    planes, bits = struct.unpack("<HH", buf[22:26] if header == 12
                                 else buf[26:30])
    if planes != 1 or bits not in (0, 1, 2, 4, 8, 16, 24, 32) or \
            not 14 + header <= pixels <= size:
        return None
    return size

def _size_evtx(buf):
    if len(buf) < 48:
        return None
    chunk_count = struct.unpack("<H", buf[42:44])[0]
    return 4096 + chunk_count * 65536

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
    return end or None

def _pe_signature_end(source, abs_pos, buf, end, cap):
    """Where a program ends whose sections end at `end`: a digital signature
    is kept after them, at the place the header's security entry gives. It is
    taken in only if a certificate is really there."""
    pe = struct.unpack("<I", buf[0x3C:0x40])[0]
    kind = buf[pe + 24:pe + 26]
    at = pe + 24 + (96 if kind == b"\x0b\x01" else 112) + 4 * 8
    if kind not in (b"\x0b\x01", b"\x0b\x02") or at + 8 > len(buf) or \
            struct.unpack("<I", buf[at - 36:at - 32])[0] < 5:
        return end
    where, size = struct.unpack("<II", buf[at:at + 8])
    if where < end or size < 8 or where + size > cap:
        return end
    head = source.read_at(abs_pos + where, 8)
    if len(head) < 8:
        return end
    length, revision, _kind = struct.unpack("<IHH", head)
    if not 8 <= length <= size or revision not in (0x100, 0x200):
        return end
    return where + size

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

def _jpeg_starts(buf, i):
    """Whether what follows the start-of-image mark at i is a segment one can
    open with: three bytes alone turn up in other data."""
    marker = buf[i + 3:i + 4]
    return marker == b"\xff" or bool(marker) and (
        marker[0] in _JPEG_SEGMENTS or marker[0] in _JPEG_SOF)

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

SIGNATURES = [
    Signature("jpg", "JPEG image", b"\xFF\xD8\xFF", b"\xFF\xD9",
              sizer=_size_jpeg, strict=True, starts=_jpeg_starts,
              beyond=carvewalk.walk_jpeg,
              category="images"),
    Signature("png", "PNG image", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82",
              sizer=_size_png, strict=True, beyond=carvewalk.walk_png,
              category="images"),
    Signature("gif", "GIF image", b"GIF89a", b"\x00\x3B", sizer=_size_gif,
              strict=True, beyond=carvewalk.walk_gif, category="images"),
    Signature("gif", "GIF image", b"GIF87a", b"\x00\x3B", sizer=_size_gif,
              strict=True, beyond=carvewalk.walk_gif, category="images"),
    Signature("bmp", "Bitmap image", b"BM", sizer=_size_bmp, max_size=64 << 20,
              strict=True, category="images"),
    Signature("tif", "TIFF image", b"II*\x00", max_size=64 << 20,
              default_size=4 << 20, category="images"),
    Signature("tif", "TIFF image", b"MM\x00*", max_size=64 << 20,
              default_size=4 << 20, category="images"),
    Signature("webp", "WebP image", '"RIFF" ?? ?? ?? ?? "WEBP"',
              sizer=_size_riff, max_size=64 << 20, category="images"),
    Signature("ico", "Windows icon", b"\0\0\1\0", max_size=16 << 20,
              walk=carvewalk.walk_icon, starts=carvewalk.icon_starts,
              strict=True, stop_at_allocated=False, category="images"),
    Signature("pdf", "PDF document", b"%PDF-", b"%%EOF", sizer=_size_pdf,
              max_size=64 << 20, strict=True, category="documents"),
    Signature("doc", "OLE compound file (DOC, XLS, PPT, MSG)",
              b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", sizer=_size_ole,
              beyond=carvewalk.walk_ole, max_size=64 << 20,
              default_size=4 << 20, category="documents"),
    Signature("rtf", "Rich text", b"{\\rtf", max_size=16 << 20,
              walk=carvewalk.walk_rtf, strict=True, category="documents"),
    Signature("zip", "ZIP / OOXML container", b"PK\x03\x04", sizer=_size_zip,
              max_size=64 << 20, strict=True, category="archives",
              header_repeats=True),
    Signature("gz", "gzip archive", b"\x1f\x8b\x08", max_size=LARGE,
              walk=carvewalk.walk_gzip, strict=True, category="archives"),
    Signature("cab", "Windows cabinet", b"MSCF\0\0\0\0", max_size=LARGE,
              walk=carvewalk.walk_cab, starts=carvewalk.cab_starts,
              strict=True, stop_at_allocated=False, category="archives"),
    Signature("rar", "RAR archive", b"Rar!\x1a\x07", max_size=64 << 20,
              default_size=4 << 20, category="archives"),
    Signature("7z", "7-Zip archive", b"7z\xbc\xaf\x27\x1c", sizer=_size_7z,
              max_size=128 << 20, default_size=4 << 20, category="archives"),
    Signature("sqlite", "SQLite database", b"SQLite format 3\x00",
              sizer=_size_sqlite, max_size=LARGE, strict=True,
              category="databases"),
    Signature("eml", "MIME message", b"Received: from", max_size=32 << 20,
              default_size=256 << 10, category="email"),
    Signature("pst", "Outlook data file (PST, OST)", b"!BDN", sizer=_size_pst,
              max_size=LARGE, default_size=16 << 20, category="email"),
    Signature("mp4", "MP4 / QuickTime / HEIC", b"ftyp", header_offset=4,
              walk=carvewalk.walk_boxes, stop_at_allocated=False,
              max_size=LARGE, default_size=8 << 20,
              category="media"),
    Signature("mov", "QuickTime movie (no ftyp)",
              '?? ?? ?? ?? "moov" ?? ?? ?? ?? "mvhd"',
              walk=carvewalk.walk_boxes, stop_at_allocated=False,
              max_size=LARGE, strict=True, category="media"),
    Signature("wmv", "Windows Media (ASF, WMV, WMA)", ASF_HEADER,
              sizer=_size_asf, max_size=LARGE, strict=True,
              category="media"),
    Signature("wav", "WAV audio", '"RIFF" ?? ?? ?? ?? "WAVE"', sizer=_size_riff,
              max_size=LARGE, category="media"),
    Signature("avi", "AVI video", '"RIFF" ?? ?? ?? ?? "AVI "', sizer=_size_riff,
              max_size=LARGE, category="media"),
    Signature("mp3", "MP3 audio", b"ID3", max_size=LARGE,
              walk=carvewalk.walk_mp3, starts=carvewalk.id3_starts,
              strict=True, category="media"),
] + [
    Signature("mp3", "MP3 audio", bytes([0xFF, b]), max_size=LARGE,
              walk=carvewalk.walk_mp3, starts=carvewalk.mp3_starts,
              strict=True, category="media")
    for b in (0xFB, 0xFA, 0xF3, 0xF2, 0xE3, 0xE2)
] + [
    Signature("evtx", "Windows event log", b"ElfFile\x00", sizer=_size_evtx,
              max_size=LARGE, strict=True, category="system"),
    Signature("reg", "Registry hive", b"regf", sizer=_size_regf,
              max_size=LARGE, default_size=4 << 20, category="system"),
    Signature("lnk", "Windows shortcut",
              b"\x4c\x00\x00\x00\x01\x14\x02\x00", max_size=64 << 10,
              default_size=8 << 10, walk=carvewalk.walk_lnk,
              category="system"),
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
    Signature("exe", "PE executable", b"MZ", sizer=_size_pe, max_size=LARGE,
              strict=True, category="executables"),
]

# Sizers that would run on into a later file given more than the probe up to
# the next header: the PDF sizer takes the last %%EOF it sees.
CUT_SIZERS = (_size_pdf,)
# Most sizers find the same length, if they find one, in the first bytes of
# the probe as in all of it, which saves reading megabytes for every small
# file. This one can take the end of the bytes for the end of the file.
FIRST_LOOK = 64 << 10
WHOLE_LOOK = (_size_pdf,)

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
        how = ("structure" if sig.sizer or sig.walk else
               "footer" if sig.foot else "estimate")
        rank = ("estimate", "footer", "structure")
        if rank.index(how) > rank.index(row["length"]):
            row["length"] = how
    order = {c: i for i, c in enumerate(CATEGORIES)}
    out.sort(key=lambda r: order.get(r["category"], len(order)))
    return out

CUSTOM_LIMITS = {
    "name": 60, "ext": 10, "pattern": 64, "header_offset": 4096,
    "footer_extra": 65536, "min_size": 512, "max_size": 4 << 30,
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

def _on_grid(buf, sig, pos, alignment, base, limit, columns):
    """Where in buf (read at pos) the header stands with its file starting on
    the grid. Only the bytes that can start a file are looked at, which is
    some ten times faster than a search of them all. columns: the bytes at
    each place on the grid, kept from one signature to the next."""
    items = sig.head.items
    # A byte that is not zero, if it has one: most of a disk can be zeros.
    k = next((j for j, b in enumerate(items) if b), None)
    if k is None:
        k = next((j for j, b in enumerate(items) if b is not None), None)
    if k is None:
        return
    first = (base + sig.header_offset - pos) % alignment
    column = columns.get(first + k)
    if column is None:
        column = columns[first + k] = buf[first + k::alignment]
    want, j = bytes([items[k]]), column.find(bytes([items[k]]))
    while j >= 0:
        i = first + j * alignment
        if i >= limit:
            return
        if sig.head.at(buf, i):
            yield i
        j = column.find(want, j + 1)

def _anywhere(buf, sig, limit):
    i = sig.head.find(buf, 0)
    while 0 <= i < limit:
        yield i
        i = sig.head.find(buf, i + 1)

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
# split is accepted on CRC matches rather than on a guess. Where one gap does
# not explain a broken chunk or member, two gaps in it are tried; that is so
# many combinations that a CRC alone could agree by chance, so it takes a
# second check as well (the PNG's image data inflating to its exact size, a
# deflated member's structure and length) or few enough combinations.
GAP_SEARCH_LIMIT = PROBE          # only hits up to this size are searched
GAP_STEP_BUDGET = 50000           # break points tried per PNG hit
GAP_ZIP_MAX_ENTRY = 64 << 20      # largest ZIP member inflated to check it
GAP_INFLATE_BUDGET = 256 << 20    # compressed bytes inflated per ZIP hit
GAP_PAIR_BUDGET = 1000000         # work on two breaks in one PNG chunk, and
GAP_PAIR_PER_SECTOR = 1000        # as much again per sector it is long
GAP_PAIR_INFLATE = 256 << 20      # the same for ZIP members, bytes per hit
GAP_ZIP_DIRECTORY = 1000000       # directory entries read per ZIP hit
GAP_PAIR_LIMIT = 1 << 19          # most combinations a CRC alone may decide
GAP_MAX_FRAGMENTS = 8             # most fragments a hit is rejoined from

def _view(data, e1, gap, a, b):
    """Bytes [a, b) of data with data[e1:e1 + gap] removed."""
    if b <= e1:
        return data[a:b]
    if a >= e1:
        return data[a + gap:b + gap]
    return data[a:e1] + data[e1 + gap:b + gap]

def _png_walk(buf, pos, end, whole=True):
    """Walks CRC-checked PNG chunks from pos. Returns (True, where the file
    ends) if they run to an IEND chunk, ending exactly at end if whole,
    otherwise (False, offset of the first chunk that does not check out)."""
    while pos + 12 <= end:
        length = struct.unpack(">I", buf[pos:pos + 4])[0]
        nxt = pos + 12 + length
        if nxt > end:
            return False, pos
        stored = struct.unpack(">I", buf[nxt - 4:nxt])[0]
        if zlib.crc32(buf[pos + 4:nxt - 4]) & 0xFFFFFFFF != stored:
            return False, pos
        if buf[pos + 4:pos + 8] == b"IEND":
            return (True, nxt) if nxt == end or not whole else (False, pos)
        pos = nxt
    return False, pos

# The chunk types of the PNG specification and its registered extensions.
_PNG_TYPES = frozenset(
    b"IDAT IEND PLTE tRNS gAMA cHRM sRGB iCCP cICP mDCV cLLI sBIT tEXt zTXt "
    b"iTXt bKGD hIST pHYs sPLT eXIf tIME acTL fcTL fdAT oFFs pCAL sCAL sTER "
    b"gIFg gIFx iDOT vpAg caNv orNT".split())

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

def _png_breaks(data, s, phase, sector, steps, known=False):
    """Yields (e1, gap): a sector-aligned break e1 and gap size for which
    removing data[e1:e1 + gap] makes the chunk at s, the first one that does
    not check out, agree with its CRC. Every chunk before s checked out, so
    the break is at or after s and before the end of the chunk at s. Only
    one break inside that chunk is considered (_png_pairs tries two). With
    known, the next chunk must be of a registered type."""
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
    # Four letters turn up all through a gap of text, so gaps followed by a
    # chunk type that exists are tried before the rest.
    sizes, others = [], []
    for gap in range(sector, n - cend + 1, sector):
        kind = data[cend + gap + 4:cend + gap + 8]
        if kind in _PNG_TYPES or (cend == n - gap and not known):
            sizes.append(gap)
        elif not known and kind.isalpha():
            others.append(gap)
    for gap in sizes + others:
        vn = n - gap
        # A break inside the 4-byte CRC itself: at most one point.
        for e1 in late_points:
            if _png_chunk_ok(data, e1, gap, s, vn):
                yield e1, gap
        want = struct.unpack(">I", data[stored_at + gap:cend + gap])[0]
        for e1 in carvegap.crc_breaks(data, s + 4, body_points, gap, stored_at,
                              want, steps):
            yield e1, gap
        if steps[0] < 0:
            return

def _png_pairs(data, s, phase, sector):
    """Yields [(e1, gap), (e1, gap)]: two gaps, each removed in turn, that
    make the chunk at s agree with its CRC where no single gap does. Image
    data (IDAT) only: it has a second check to tell a right pair from one
    whose CRC agrees by chance."""
    n = len(data)
    first = s + (-(phase + s) % sector)
    steps = [GAP_PAIR_BUDGET]
    if s + 8 <= n:
        length = min(n, struct.unpack(">I", data[s:s + 4])[0])
        steps[0] += length // sector * GAP_PAIR_PER_SECTOR
    if first < s + 8:
        # One break in the chunk's length and type, one after them.
        for g1 in range(sector, n - first - 12 + 1, sector):
            if _view(data, first, g1, s + 4, s + 8) != b"IDAT":
                continue
            rest = data[:first] + data[first + g1:]
            tries = [GAP_STEP_BUDGET]
            for e2, g2 in _png_breaks(rest, s, phase, sector, tries, True):
                if e2 > first and _png_part_ok(rest, s, e2, g2):
                    yield [(first, g1), (e2, g2)]
            steps[0] -= GAP_STEP_BUDGET - tries[0] + 1000
            if steps[0] < 0:
                return
        first += sector
    if data[s + 4:s + 8] != b"IDAT":
        return
    cend = s + 12 + struct.unpack(">I", data[s:s + 4])[0]
    if cend > n:
        return
    points = list(range(first, cend - 3, sector))
    for total in range(2 * sector, n - cend + 1, sector):
        if data[cend + total + 4:cend + total + 8] not in _PNG_TYPES:
            continue
        want = struct.unpack(">I", data[cend + total - 4:cend + total])[0]
        for e1, g1, e2 in carvegap.crc_two_breaks(
                data, s + 4, points, total, cend - 4, want, sector, steps):
            rest = data[:e1] + data[e1 + g1:]
            if _png_part_ok(rest, s, e2, total - g1):
                yield [(e1, g1), (e2, total - g1)]
        if steps[0] < 0:
            return

def _png_part_ok(data, s, e1, gap):
    """Whether the image data up to and including the chunk at s inflates
    with data[e1:e1 + gap] removed."""
    end = s + 12 + struct.unpack(">I", data[s:s + 4])[0]
    return carvegap.png_image_ok(data[:e1] + data[e1 + gap:end + gap], end,
                                 False)

def _png_split(data, phase, sector, confirm=False):
    """The gaps whose removal makes every chunk CRC agree and the chunks run
    to IEND at the end: [] if data is already a valid PNG, a list of
    (e1, gap) to remove in turn (each in the coordinates left by the ones
    before it), or None if no such set of gaps is found."""
    ok, s = _png_walk(data, 8, len(data))
    if ok:
        return []
    found = _png_search(data, s, phase, sector, GAP_MAX_FRAGMENTS - 1)
    return found[0] if found else None

def _png_search(data, s, phase, sector, depth, whole=True, image=False):
    """(cuts, where the file ends once they are made), or None. With whole,
    the file must end at the end of data; without, it ends at its IEND.
    image: its image data must also inflate to the picture's exact size."""
    # Each gap is placed only once the chunk it breaks agrees with its CRC,
    # so a wrong guess fails at that chunk; the search goes on from the
    # next chunk that does not check out. Removing whole sectors keeps the
    # later break points on the same sector phase.
    if depth <= 0:
        return None

    def follow(cuts, image):
        rest = data
        for e1, gap in cuts:
            rest = rest[:e1] + rest[e1 + gap:]
        ok, s2 = _png_walk(rest, s, len(rest), whole)
        if ok:
            if image and not carvegap.png_image_ok(rest, s2, True):
                return None
            return cuts, s2
        if s2 <= s:
            return None
        more = _png_search(rest, s2, phase, sector, depth - len(cuts), whole,
                           image)
        return more and (cuts + more[0], more[1])

    steps = [GAP_STEP_BUDGET]
    for cut in _png_breaks(data, s, phase, sector, steps, not whole):
        got = follow([cut], image)
        if got:
            return got
    if depth >= 2:
        for cuts in _png_pairs(data, s, phase, sector):
            got = follow(cuts, True)
            if got:
                return got
    return None

def _zip_member_ok(buf, at, entry):
    """Checks one ZIP member whose local header starts at `at` in buf by
    inflating it and comparing the CRC the central directory records. The
    CRC and sizes the member itself repeats, in its local header or after
    its data, must agree too: they tell it from another version of the same
    file, which can share every byte up to a break."""
    flags, method, crc, csize, usize = entry[1:6]
    if buf[at:at + 4] != b"PK\x03\x04" or at + 30 > len(buf):
        return False
    nlen, elen = struct.unpack("<HH", buf[at + 26:at + 30])
    start = at + 30 + nlen + elen
    comp = buf[start:start + csize]
    if len(comp) != csize:
        return False
    own = struct.unpack("<III", buf[at + 14:at + 26])
    if flags & 8:
        after = buf[start + csize:start + csize + 16]
        if own != (crc, csize, usize) and \
                struct.pack("<III", crc, csize, usize) not in (
                    after[:12], after[4:] if after[:4] == b"PK\x07\x08"
                    else b""):
            return False
    elif own != (crc, csize, usize):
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

def _zip_member_breaks(data, entry, lo, hi, phase, sector, gap, steps,
                       inflate):
    """Break points in [lo, hi] at which splicing out the gap makes the
    member whose local header is at entry[0] check out."""
    at = entry[0]
    flags, method, crc, csize, usize = entry[1:6]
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
        for e1 in carvegap.crc_breaks(data, start, body, gap, start + csize, crc,
                              steps):
            yield e1
    elif method == 8:
        for e1 in carvegap.inflate_breaks(data, start, body, gap, start + csize,
                                  usize, crc, inflate):
            yield e1
    # A break after the member's data and before the next header leaves
    # the member intact; the whole-archive check below decides it.
    for e1 in [e for e in points if e > start + csize]:
        yield e1

def _zip_member_pairs(data, entry, hi, phase, sector, total, inflate):
    """Yields [(e1, gap), (e1, gap)]: two gaps coming to total, both inside
    the data of the member whose local header is at entry[0], that make it
    check out where no single gap does."""
    at = entry[0]
    flags, method, crc, csize, usize = entry[1:6]
    nlen, elen = struct.unpack("<HH", data[at + 26:at + 30])
    start = at + 30 + nlen + elen
    end = start + csize
    first = start + (-(phase + start) % sector)
    points = list(range(first, min(hi, end) + 1, sector))
    if method == 8:
        found = carvegap.inflate_two_breaks(data, start, points, total, end,
                                            usize, crc, sector, inflate)
    elif method == 0 and \
            len(points) ** 2 // 2 * (total // sector) <= GAP_PAIR_LIMIT:
        # A stored member has only its CRC to go by: tried only where the
        # combinations are few enough for it to be decisive, and believed
        # only if exactly one agrees.
        found = list(carvegap.crc_two_breaks(
            data, start, points, total, end, crc, sector, [GAP_PAIR_BUDGET]))
        if len(found) != 1:
            return
    else:
        return
    for e1, g1, e2 in found:
        yield [(e1, g1), (e2, total - g1)]

def _zip_directory(buf, p, end, count):
    """The central directory of count entries that fills buf[p:end], as
    [(local header offset, flags, method, CRC, compressed size, size, name,
    time and date)], or None if it does not parse."""
    entries = []
    for _ in range(count):
        if p + 46 > end or buf[p:p + 4] != b"PK\x01\x02":
            return None
        flags, method, when = struct.unpack("<HHI", buf[p + 8:p + 16])
        crc, csize, usize = struct.unpack("<III", buf[p + 16:p + 28])
        nlen, elen, clen = struct.unpack("<HHH", buf[p + 28:p + 34])
        lho = struct.unpack("<I", buf[p + 42:p + 46])[0]
        entries.append((lho, flags, method, crc, csize, usize,
                        buf[p + 46:p + 46 + nlen], when))
        p += 46 + nlen + elen + clen
    return entries if p == end else None

def _zip_local_name(buf, at):
    """The name in the local header at buf[at], or None if none is there."""
    if buf[at:at + 4] != b"PK\x03\x04" or at + 30 > len(buf):
        return None
    return buf[at + 30:at + 30 +
               struct.unpack("<H", buf[at + 26:at + 28])[0]]

def _zip_not_ours(buf, end):
    """Whether the end record at buf[end] is another archive's rather than
    that of the one starting at buf[0]: its directory names another first
    member, or every member it lists is in place for an archive that starts
    later in buf (one stored inside this one, or lying in its gap)."""
    count, cd_size, cd_off = struct.unpack("<HII", buf[end + 10:end + 20])
    if 0xFFFFFFFF in (cd_size, cd_off) or count == 0xFFFF:
        return False
    entries = _zip_directory(buf, end - cd_size, end, count)
    if not entries:
        return False                      # broken itself: nothing to go by
    first = min(entries)
    if first[0] == 0 and first[6] != _zip_local_name(buf, 0):
        return True
    base = end - cd_size - cd_off
    return base > 0 and all(_zip_local_name(buf, base + e[0]) == e[6]
                            for e in entries)

def _zip_broken_directory(data, eocd, count, cd_size, cd_off, phase, sector):
    """Yields (e1, gap) for each single gap in a ZIP's central directory (or
    between it and the end record) with which the directory parses exactly:
    count entries that fill cd_size bytes, the first member at offset 0. It
    starts where the end record says plus the gaps before it."""
    total = eocd - cd_size - cd_off
    steps = GAP_ZIP_DIRECTORY
    for before in range(0, total, sector):
        p0, gap = cd_off + before, total - before
        # Follow the entries from p0: the break is in the last one that
        # still starts like an entry, or in the start of the next.
        p, q = p0, None
        for _ in range(count):
            if data[p:p + 4] != b"PK\x01\x02" or p + 46 > eocd:
                break
            q = p
            p += 46 + sum(struct.unpack("<HHH", data[p + 28:p + 34]))
            steps -= 1
        if q is None:
            continue
        if steps < 0:
            return
        stop = min(max(p + 3, q + 46), p0 + cd_size)
        for e1 in range(q + (-(phase + q) % sector), stop + 1, sector):
            if e1 <= p0:
                continue
            # Only the entries from the broken one on need another look.
            tail = data[q:e1] + data[e1 + gap:eocd]
            left = _zip_directory_length(tail)
            if left is None:
                continue
            steps -= count
            whole = _zip_directory(data[p0:e1] + data[e1 + gap:eocd], 0,
                                   cd_size, count)
            if whole and min(whole)[0] == 0:
                yield e1, gap

def _zip_directory_length(buf):
    """How many entries fill buf exactly, or None if they do not."""
    p, n = 0, 0
    while p + 46 <= len(buf) and buf[p:p + 4] == b"PK\x01\x02":
        p += 46 + sum(struct.unpack("<HHH", buf[p + 28:p + 34]))
        n += 1
    return n if p == len(buf) else None

def _zip_locals_agree(buf, entries):
    """Whether every member's local header repeats what the directory says
    of it: name, method, time and, where it has them, CRC and sizes."""
    for lho, flags, method, crc, csize, usize, name, when in entries:
        if _zip_local_name(buf, lho) != name:
            return False
        lmethod, lwhen, lcrc, lcsize, lusize = struct.unpack(
            "<HIIII", buf[lho + 8:lho + 26])
        if (lmethod, lwhen) != (method, when) or \
                not flags & 8 and (lcrc, lcsize, lusize) != (crc, csize,
                                                             usize):
            return False
    return True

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
    # The central directory records where it should start; if it actually
    # starts later, that difference is the size of all the gaps together.
    total = eocd - cd_size - cd_off
    if total == 0 and not confirm:
        return []
    if total < 0 or total % sector or not count:
        return None
    entries = _zip_directory(data, eocd - cd_size, eocd, count)
    budget, pairs = [GAP_INFLATE_BUDGET], [GAP_PAIR_INFLATE]
    if entries is not None:
        return _zip_members(data, entries, cd_off, total, phase, sector,
                            GAP_MAX_FRAGMENTS - 1, budget, pairs)
    # The directory itself is broken. The bytes of it that no member's CRC
    # covers are held against the local headers instead, and only one way
    # of mending it may work.
    found = []
    for e1, gap in _zip_broken_directory(data, eocd, count, cd_size, cd_off,
                                         phase, sector):
        rest = data[:e1] + data[e1 + gap:]
        end = eocd - gap
        entries = _zip_directory(rest, end - cd_size, end, count)
        cuts = entries and _zip_members(
            rest, entries, cd_off, total - gap, phase, sector,
            GAP_MAX_FRAGMENTS - 2, budget, pairs)
        if cuts is None:
            continue
        for at, size in cuts:
            rest = rest[:at] + rest[at + size:]
        if _zip_locals_agree(rest, entries):
            found.append([(e1, gap)] + cuts)
        if len(found) > 1:
            return None
    return found[0] if found and budget[0] >= 0 else None

def _zip_members(data, entries, cd_off, total, phase, sector, depth, budget,
                 pairs):
    """_zip_split once the directory is read: the gaps before it."""
    for entry in entries:
        if entry[1] & 1 or entry[5] > GAP_ZIP_MAX_ENTRY or \
                entry[0] >= cd_off:
            return None                   # encrypted, huge or inconsistent
    entries = sorted(entries)
    if total == 0:
        return [] if _zip_all_ok(data, entries, GAP_INFLATE_BUDGET) else None
    return _zip_search(data, entries, cd_off, total, 0, phase, sector,
                       depth, budget, pairs)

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

def _zip_search(data, entries, cd_off, rem, i, phase, sector, depth, budget,
                pairs):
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
        # The gap may hold another archive, with headers of its own.
        sizes.sort(key=lambda g: (_zip_local_name(data, at + g)
                                  != entries[k][6], g))
        hi = at
    else:
        sizes, hi = [rem], cd_off
    entry = entries[k - 1]

    def follow(cuts, gap):
        rest = data
        for e1, size in cuts:
            rest = rest[:e1] + rest[e1 + size:]
        if not _zip_member_ok(rest, entry[0], entry):
            return None
        if gap == rem:
            return cuts if _zip_all_ok(rest, entries, GAP_INFLATE_BUDGET) \
                else None
        more = _zip_search(rest, entries, cd_off, rem - gap, k, phase,
                           sector, depth - len(cuts), budget, pairs)
        return None if more is None else cuts + more

    for gap in sizes:
        for e1 in _zip_member_breaks(data, entry, entry[0] + 4, hi, phase,
                                     sector, gap, [GAP_STEP_BUDGET], budget):
            got = follow([(e1, gap)], gap)
            if got is not None:
                return got
            if budget[0] < 0:
                return None
    for gap in sizes if depth >= 2 else ():
        for cuts in _zip_member_pairs(data, entry, hi, phase, sector, gap,
                                      pairs):
            got = follow(cuts, gap)
            if got is not None:
                return got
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

def _pdf_split(data, phase, sector, confirm=False):
    """carvepdf.pdf_split, but not where the gaps would cut into a PDF that
    is whole as it stands up to an earlier %%EOF: that one needs no gap to
    explain it, and what follows it is another file's. (Gaps after it are
    in what a later save added.)"""
    cuts = carvepdf.pdf_split(data, phase, sector, confirm)
    if not cuts:
        return cuts
    at = data.find(b"%%EOF")
    for _ in range(FAR_ENDS):
        end = _size_pdf(data[:at + 7]) if at >= 0 else len(data)
        if end >= len(data):
            break
        if cuts[0][0] < end and carvepdf.pdf_split(
                data[:end], phase, sector, confirm=True) == []:
            return None
        at = data.find(b"%%EOF", at + 5)
    return cuts

_GAP_RESOLVERS = {"png": ("png_crc", _png_split),
                  "zip": ("zip_crc", _zip_split),
                  "pdf": ("pdf_xref", _pdf_split)}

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


def _probe_segments(abs_pos, cap, merged, sector):
    """[[offset, length], ...]: the first cap bytes from abs_pos on that lie
    in no allocated extent."""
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
    return segments


def _open_carve(source, sig, abs_pos, end, merged, sector, align_base):
    """For a JPEG or GIF: reads up to GAP_SEARCH_LIMIT bytes from its
    header, skipping allocated extents, and looks for the unallocated gaps
    whose removal makes it decode to its end. Returns (segments, check,
    gaps_removed) as _gap_carve does, or None."""
    check, resolver, _ = _OPEN_RESOLVERS[sig.ext]
    cap = min(sig.max_size, end - abs_pos, GAP_SEARCH_LIMIT)
    segments = _probe_segments(abs_pos, cap, merged, sector)
    return _resolve(source, segments, check, resolver,
                    (abs_pos - align_base) % sector, sector)


def _resolve(source, segments, check, resolver, phase, sector):
    """Runs a resolver that finds the file's end itself (it returns the gaps
    and the length once they are out) over the bytes of segments."""
    data = b"".join(source.read_at(o, n) for o, n in segments)
    total = sum(n for _, n in segments)
    if len(data) < total:
        segments = _cut(segments, len(data), total)
    try:
        found = resolver(data, phase, sector)
    except (struct.error, ValueError, IndexError):
        return None
    if found is None:
        return None
    cuts, length = found
    for e1, gap in cuts:
        segments = _cut(segments, e1, e1 + gap)
    segments = _cut(segments, length, total + 1)
    if not segments or len(segments) > GAP_MAX_FRAGMENTS:
        return None
    return segments, check, len(cuts)


# -- past another file of the same type ------------------------------------------
#
# A PNG or PDF is sized within the bytes up to the next header of its own
# type, so one whose gap holds another such file was cut short there. When it
# is not confirmed as sized, it is looked for once more over the whole probe,
# later headers included, with the same checks. Its end is not known then:
# a PNG's is where its chunks lead, a PDF's one of the %%EOF markers.
FAR_ENDS = 32                 # %%EOF markers tried per PDF


def _png_far(data, phase, sector):
    ok, s = _png_walk(data, 8, len(data), False)
    if ok:
        return ([], s) if carvegap.png_image_ok(data, s, True) else None
    # Its own first chunk must be there to go on from.
    if s < 33 or data[12:16] != b"IHDR":
        return None
    # A chunk that a later PNG's own chunks lead to is that file's, not one
    # to go on to from here. Its type is blanked in the copy searched, which
    # keeps two pictures that begin alike (screenshots do) apart, and saves
    # searching every gap up to every other picture.
    sign, work = b"\x89PNG\r\n\x1a\n", bytearray(data)
    head = data.find(sign, 8)
    while head >= 0:
        at = head + 8
        while at + 12 <= len(data):
            nxt = at + 12 + struct.unpack(">I", data[at:at + 4])[0]
            if not any(work[at + 4:at + 8]):
                break                     # followed from another header
            work[at + 4:at + 8] = bytes(4)
            if data[at + 4:at + 8] == b"IEND" or \
                    data[nxt + 4:nxt + 8] not in _PNG_TYPES:
                break
            at = nxt
        head = data.find(sign, head + 8)
    return _png_search(bytes(work), s, phase, sector, GAP_MAX_FRAGMENTS - 1,
                       False, True)


def _pdf_far(data, phase, sector):
    heads, at = set(), data.find(b"%PDF-", 5)
    while at >= 0:
        if (phase + at) % sector == 0:
            heads.add(at)
        at = data.find(b"%PDF-", at + 5)
    ends, at = [], data.find(b"%%EOF")
    while at >= 0 and len(ends) < FAR_ENDS:
        ends.append(_size_pdf(data[at:at + 7]) + at)
        at = data.find(b"%%EOF", at + 5)
    # From the last: a PDF saved again keeps its earlier %%EOF markers.
    for end in reversed(ends):
        # Not where a later PDF runs whole to that end: its table is then as
        # far past where it is recorded as that PDF's header is from here.
        sx = data.rfind(b"startxref", 0, end)
        rec = re.match(rb"\s*(\d{1,10})", data[sx + 9:sx + 30])
        head = data.rfind(b"xref", 0, max(sx, 0)) - int(rec.group(1)) \
            if sx >= 0 and rec else -1
        if head in heads and carvepdf.pdf_split(
                data[head:end], (phase + head) % sector, sector,
                confirm=True) == []:
            continue
        cuts = _pdf_split(data[:end], phase, sector, confirm=True)
        if cuts is not None and not any(
                carvepdf.pdf_split(data[h:end], (phase + h) % sector, sector,
                                   confirm=True) == []
                for h in heads if h < end):
            return cuts, end - sum(gap for _, gap in cuts)
    return None


_FAR_RESOLVERS = {"png": ("png_crc", _png_far), "pdf": ("pdf_xref", _pdf_far)}


def _far_carve(source, sig, abs_pos, end, merged, sector, align_base):
    """For a PNG or PDF not confirmed within its first bounds: (segments,
    check, gaps_removed) as _gap_carve gives them, or None."""
    check, resolver = _FAR_RESOLVERS[sig.ext]
    cap = min(sig.max_size, end - abs_pos, GAP_SEARCH_LIMIT)
    segments = _probe_segments(abs_pos, cap, merged, sector)
    return _resolve(source, segments, check, resolver,
                    (abs_pos - align_base) % sector, sector)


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
                   "limit", "not_this_file")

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
    cap = min(sig.max_size, end - abs_pos, PROBE)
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

def _hit(source, sig, offset, length, method, fragments, alignment,
         verify_entropy):
    head = source.read_at(offset, min(
        512, fragments[0][1] if fragments else length))
    return {
        "offset": offset, "length": length, "ext": sig.ext, "type": sig.name,
        "method": method, "bounded": method in BOUNDED,
        "aligned": alignment > 1,
        "entropy": round(entropy_mod.of(head), 3) if verify_entropy else None,
        "id": "carve:%d:%s" % (offset, sig.ext),
    }


def carve(source, start=0, end=None, extensions=None, exclude=None,
          alignment=512, align_base=0, window=8 << 20, progress=None,
          max_hits=MAX_HITS, verify_entropy=True, signatures=None,
          partial=True, ended=None, max_size=None):
    """max_size: the largest file to carve, None for any size. ended: a dict
    that is given "at", the place up to which all was searched, if carving
    ends early at max_hits, and "over", the files left out because they are
    larger than max_size (length None: how much larger is not known)."""
    end = end if end is not None else source.size
    sigs = signatures if signatures is not None else [
        s for s in SIGNATURES if extensions is None or s.ext in extensions]
    merged = _merge(exclude or [])
    sector = alignment if alignment > 1 else 512
    results = []
    searched_heads = []
    blank = bytes(window)
    ends = _Ends(source, end)
    later = []            # files whose end was not in the first look at them
    wanted = set()        # their types
    over = {}
    checked = set()       # see _one_file_per_end
    broken = set()        # see _dedupe
    songs = []            # where MP3s were found
    pos = start
    total = max(1, end - start)
    overlap = max(4096, max([len(s.head) + s.header_offset for s in sigs] or [0]))

    while pos < end and len(results) < max_hits:
        buf = source.read_at(pos, min(window, end - pos))
        if not buf:
            break
        last = pos + len(buf) >= end
        limit = len(buf) if last else max(1, len(buf) - overlap)
        columns = {}
        for sig in sigs:
            for i in (_on_grid(buf, sig, pos, alignment, align_base, limit,
                               columns) if alignment > 1
                      else _anywhere(buf, sig, limit)):
                abs_pos = pos + i - sig.header_offset
                if abs_pos < start or abs_pos >= end or abs_pos < 0:
                    continue
                if alignment > 1 and (abs_pos - align_base) % alignment:
                    continue
                if sig.ext == "pdf":
                    ends.pdf_starts.add(abs_pos)
                if merged and _excluded(abs_pos, merged):
                    continue
                if sig.starts and not sig.starts(buf, i - sig.header_offset):
                    continue
                walked = stopped = None
                if sig.walk:
                    if sig.ext == "mp3" and any(
                            a < abs_pos < b for a, b in songs):
                        continue            # a frame further on in a song
                    walked, stopped = _walk(source, sig, sig.walk, abs_pos,
                                            end, merged, max_size)
                    if stopped == "over":
                        over[abs_pos, sig.ext] = walked.length
                        continue
                    if walked and stopped == "limit" and not partial:
                        over[abs_pos, sig.ext] = None
                        continue
                    if walked is None and sig.strict or \
                            stopped and not partial:
                        continue
                if walked:
                    length = walked.length
                    method = "partial" if stopped else walked.method
                    if sig.ext == "mp3":
                        songs = songs[-64:] + [(abs_pos, abs_pos + length)]
                    if sig.ext == "mp3" or walked.content == "ok":
                        checked.add((sig.ext, abs_pos))
                else:
                    length, method = _determine_length(
                        source, sig, abs_pos, end, merged=merged,
                        sector=sector, most=max_size)
                    if method != "structure" and sig.beyond and \
                            end - abs_pos > PROBE:
                        walked, stopped = _walk(
                            source, sig, sig.beyond, abs_pos, end, merged,
                            max_size)
                        if walked and walked.length > PROBE and (
                                partial or not stopped or stopped == "over"):
                            length = walked.length
                            method = "over" if stopped == "over" else \
                                "partial" if stopped else walked.method
                        else:
                            walked = stopped = None
                    if method == "over":
                        over[abs_pos, sig.ext] = length
                        continue
                    if sig.ext in ("zip", "pdf") and not sig.custom and \
                            end - abs_pos > PROBE and (
                                sig.ext == "pdf" or method == "none"):
                        later.append((sig, abs_pos))
                        wanted.add(sig.ext)
                fragments, split_by, verified_by = None, None, None
                found = None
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
                    elif sig.ext in ("zip", "png") and not sig.custom:
                        broken.add((sig.ext, abs_pos))
                if sig.ext in _FAR_RESOLVERS and not sig.custom and \
                        not found and not walked:
                    found = _far_carve(source, sig, abs_pos, end, merged,
                                       sector, align_base)
                    if found:
                        segments, check, removed = found
                        length = segments[-1][0] + segments[-1][1] - abs_pos
                        method, fragments = "structure", None
                        if len(segments) > 1:
                            fragments, verified_by = segments, check
                            split_by = check if removed else "allocated_extent"
                if found and not sig.custom:
                    checked.add((sig.ext, abs_pos))
                    broken.discard((sig.ext, abs_pos))
                if sig.ext in _OPEN_RESOLVERS and not sig.custom and \
                        not walked and not verified_by and not any(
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
                content = walked.content if walked else None
                if method in BOUNDED and not sig.custom and \
                        sig.ext in _CONTENT and length <= PROBE:
                    content = carvewalk.content_of(sig.ext, b"".join(
                        source.read_at(o, n) for o, n in
                        fragments or [[abs_pos, length]]),
                        known=bool(verified_by) or sig.ext == "png" and
                        (sig.ext, abs_pos) in checked)
                    if content == "damaged" and sig.ext != "sqlite":
                        broken.add((sig.ext, abs_pos))
                        checked.discard((sig.ext, abs_pos))
                hit = _hit(source, sig, abs_pos, length, method, fragments,
                           alignment, verify_entropy)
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
                if content:
                    hit["content"] = content
                if sig.custom:
                    hit["custom"] = True
                    hit["id"] = "carve:%d:%s:custom" % (abs_pos, sig.ext)
                results.append(hit)
                if len(results) >= max_hits:
                    break
            if len(results) >= max_hits:
                break
        if len(results) >= max_hits:
            # The types later in the list were not looked for in this window.
            if ended is not None:
                ended["at"] = pos
            break
        if wanted and buf != blank:
            ends.note(pos, buf, "zip" in wanted, "pdf" in wanted)
        if pos + len(buf) >= end:
            pos = end
        else:
            pos += max(1, len(buf) - overlap)
        if progress:
            progress(min(1.0, (pos - start) / total), results)

    known = {(r["ext"], r["offset"]): r for r in results if "custom" not in r}
    for sig, offset in later:
        hit = known.get((sig.ext, offset))
        length = ends.zip(offset) if sig.ext == "zip" else \
            ends.pdf(offset, sector)
        if hit and (not length or length <= hit["length"] or
                    hit.get("verified_by")):
            # The first of the two ends of a PDF made to be read while it
            # loads says that its table is at 0. The rest is gone.
            if sig.ext == "pdf" and not hit.get("fragments") and \
                    ends.only_first(offset, hit["length"]):
                hit["content"] = "damaged"
            continue
        if not length:
            continue
        if max_size and length > max_size:
            over[offset, sig.ext] = length
            if hit:
                results.remove(hit)
            continue
        if hit:
            results.remove(hit)
        results.append(_hit(source, sig, offset, length, "structure", None,
                            alignment, verify_entropy))
    if ended is not None and over:
        ended["over"] = [{"offset": o, "ext": e, "length": n}
                         for (o, e), n in sorted(over.items())]
    results.sort(key=lambda r: (r["offset"], -r["length"]))
    results = _one_file_per_end(source, results, checked, end, merged, sector,
                                partial)
    return _dedupe(results, broken, checked, sector, align_base)

# Types whose own checksums, or whose tables' places, are looked at.
_CONTENT = ("png", "zip", "sqlite")


class _Reader:
    """read(offset, size) from one place on and no further than cap, for a
    file that is read from its start to an end not yet known."""

    def __init__(self, source, base, cap):
        self.source, self.base, self.cap = source, base, cap
        self.at, self.buf = 0, b""

    def __call__(self, offset, size):
        size = min(size, self.cap - offset)
        if offset < 0 or size <= 0:
            return b""
        i = offset - self.at
        if i < 0 or i + size > len(self.buf):
            ahead = FIRST_LOOK if not self.buf else 1 << 20
            self.at, i = offset, 0
            self.buf = self.source.read_at(
                self.base + offset, min(max(size, ahead), self.cap - offset))
        return self.buf[i:i + size]


def _foreign_sector(source, base, length):
    """(offset, why) of the first whole sector after the one at base, and
    before length, that is empty or has another file's header, or None."""
    zero, at = bytes(512), 512
    while at + 512 <= length:
        buf = source.read_at(base + at, min(1 << 20, (length - at) & ~511))
        if len(buf) < 512:
            break
        for i in range(0, len(buf) - 511, 512):
            if buf.startswith(zero, i):
                return at + i, "empty_sector"
            if buf.startswith(_PARTIAL_HEADERS, i):
                return at + i, "other_file"
        at += len(buf) & ~511
    return None


def _walk(source, sig, walk, abs_pos, end, merged, most):
    """(what the type's walk found, why it stops early if it does, or "over"
    if it is whole and longer than most)."""
    cap, stop = end - abs_pos, "end_of_data"
    # A type that says how long it is is not read beyond its own records.
    reads_all = sig.stop_at_allocated and walk is sig.walk
    if reads_all and most and most < cap:
        cap, stop = most, "limit"
    if merged and reads_all:
        nxt = _next_excluded(abs_pos, merged)
        if nxt is not None and nxt - abs_pos <= cap:
            cap, stop = nxt - abs_pos, "allocated"
    try:
        got = walk(_Reader(source, abs_pos, cap), cap)
    except (struct.error, ValueError, IndexError):
        got = None
    if got is not None and sig.ext == "gz" and got.content != "ok":
        # What overwrote it can go on making sense as compressed data, to an
        # end that is not the file's. An empty sector, or one that starts
        # another file, shows where the overwriting began.
        cut = _foreign_sector(source, abs_pos, got.length)
        if cut:
            return carvewalk.Walk(cut[0], partial=cut[1]), cut[1]
    if got is None or not 0 < got.length <= end - abs_pos:
        return None, None
    if most and got.length > most:
        return got, "over"
    return got, stop if got.partial == "end" else got.partial


def _first_size(sig, whole, cut=None):
    """The length the sizer gives for the bytes up to the next header, or
    else for all of them: a header can recur inside a file (an EXIF
    thumbnail, "BM" in pixels)."""
    if cut is None:
        nxt = (-1 if sig.header_repeats
               else sig.head.find(whole, sig.header_offset + 1))
        cut = whole[:nxt - sig.header_offset] if nxt > sig.header_offset \
            else whole
    for buf in (cut, whole) if len(cut) < len(whole) and \
            sig.sizer not in CUT_SIZERS else (cut,):
        try:
            n = sig.sizer(buf)
        except Exception:
            n = None
        if n:
            return n
    return None

def _determine_length(source, sig, abs_pos, end, merged=None, sector=512,
                      most=None):
    """(length, how it is known). "over": the file's own structure shows a
    length, and it is more than most."""
    room = end - abs_pos
    if room <= 0:
        return 0, "none"
    cap = room if sig.sizer else min(sig.max_size, room, most or room)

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
        n = None
        if cap > FIRST_LOOK and sig.sizer not in WHOLE_LOOK:
            whole = source.read_at(abs_pos, FIRST_LOOK)
            n = _first_size(sig, whole)
        if not n:
            probe, cut = read_probe()
            whole = probe_cache[1]
            n = _first_size(sig, whole, probe)
        if n and 0 < n <= room and (
                n <= LARGE or carvewalk.length_is_sure(sig.ext, whole)):
            if sig.sizer is _size_pe:
                n = _pe_signature_end(source, abs_pos, whole, n, room)
            elif sig.ext == "avi":
                n = min(room, carvewalk.riff_rest(
                    lambda at, size: source.read_at(abs_pos + at, size), n))
            return n, "over" if most and n > most else "structure"
        cap = min(sig.max_size, room, most or room)
    if sig.foot and sig.custom and cap > PROBE:
        return _far_footer(source, sig, abs_pos, cap, merged, sector)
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

def _far_footer(source, sig, abs_pos, cap, merged, sector):
    """_determine_length for a custom signature that may run past PROBE: its
    footer is looked for up to the next header, or as far as the signature
    allows."""
    after = sig.header_offset + len(sig.head)
    keep = max(len(sig.head), len(sig.foot))
    pos, found, stop = after, None, None
    while pos < cap and stop is None and (found is None or sig.footer_last):
        buf = source.read_at(abs_pos + pos, min(PROBE, cap - pos))
        if not buf:
            break
        nxt = sig.head.find(buf, 0)
        if nxt >= 0:
            stop = pos + nxt - sig.header_offset
            buf = buf[:max(0, nxt - sig.header_offset)]
        at = (sig.foot.rfind if sig.footer_last else sig.foot.find)(buf, 0)
        if at >= 0:
            found = pos + at
        pos += max(1, len(buf) - keep + 1)
    if found is not None:
        return min(found + len(sig.foot) + sig.footer_extra, cap), "footer"
    if sig.missing_footer == "discard":
        return 0, "none"

    def probe():
        return source.read_at(abs_pos, min(cap, PROBE)), False
    n, method = _estimate(source, sig, abs_pos, cap, probe, merged, sector)
    return (stop, "next_header") if stop is not None and 0 < stop < n \
        else (n, method)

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

_REJOIN_KEYS = ("fragments", "split_by", "gaps", "gap", "verified_by")

def _one_file_per_end(source, results, checked, end, merged, sector, partial):
    """Two files of one type cannot share an end. Where a rejoined PNG, ZIP
    or PDF ends where a later hit does, the two begin alike and the later
    one, being nearer, is the file; the start of the other is kept as a
    partial picture if it is one, and dropped if not. A PDF has no checksum
    over the whole file to settle it, so where two PDFs would both be
    rejoined to one end neither is: the later is kept as carved, header to
    end marker, unconfirmed. checked: the (type,
    offset) of every hit its own structure bears out."""
    last, ends = {}, {}
    for r in results:
        if (r["ext"], r["offset"]) in checked:
            key = (r["ext"], r["offset"] + r["length"])
            last[key] = max(last.get(key, 0), r["offset"])
            ends[key] = ends.get(key, 0) + ("split_by" in r)
    out = []
    for r in results:
        if r["ext"] == "pdf" and r.get("split_by") == "pdf_xref" and \
                ends[("pdf", r["offset"] + r["length"])] > 1 and \
                last[("pdf", r["offset"] + r["length"])] == r["offset"]:
            r = dict((k, v) for k, v in r.items() if k not in _REJOIN_KEYS)
        if r.get("split_by") in (None, "allocated_extent") or \
                last.get((r["ext"], r["offset"] + r["length"]),
                         r["offset"]) == r["offset"]:
            out.append(r)
            continue
        sig = next(s for s in SIGNATURES if s.ext == r["ext"])
        got = partial and _partial_length(source, sig, r["offset"], end,
                                          merged, sector)
        if got:
            r = dict((k, v) for k, v in r.items() if k not in _REJOIN_KEYS)
            r.update(length=got[0], method="partial", bounded=False,
                     partial={"reason": got[1]})
            out.append(r)
    return out

def _dedupe(results, broken=(), checked=(), sector=512, align_base=0):
    """Drops hits that are part of another. broken: (type, offset)
    of ZIPs and PNGs whose own checksums say other data is in them that could
    not be taken out. It may be a file in its own right, so they hide
    nothing. checked: those whose own structure bears out all they hold.

    Any other hit has its length from its header alone. If the rest of it was
    overwritten, whole files lie in what it claims. One that starts where a
    file can start is therefore kept, and says which hit it lies in."""
    out, open_hits = [], []
    for r in results:
        open_hits = [p for p in open_hits
                     if p["offset"] + p["length"] > r["offset"]]
        around = None
        contained = False
        for prev in reversed(open_hits):
            # A partial file holds only data checked to be its own, so a
            # partial hit inside it is part of it. A whole file inside it
            # (its thumbnail) stays listed: it may be the only complete
            # picture left.
            if (prev.get("ext"), prev["offset"]) in broken and \
                    not prev.get("partial"):
                continue
            if not (prev.get("bounded") or
                    (prev.get("partial") and r.get("partial"))):
                continue
            if prev["length"] > r["length"] and _within(r, prev):
                if prev.get("bounded") and not (
                        r.get("partial") and r["ext"] in _PARTIAL) and \
                        r["offset"] > prev["offset"] and \
                        (r["offset"] - align_base) % sector == 0 and \
                        (prev["ext"], prev["offset"]) not in checked:
                    around = around or prev
                    continue
                contained = True
                break
        if contained:
            continue
        if around:
            r = dict(r, inside={"offset": around["offset"],
                                "ext": around["ext"]})
        out.append(r)
        if r.get("bounded") or r.get("partial"):
            open_hits.append(r)
    return out
