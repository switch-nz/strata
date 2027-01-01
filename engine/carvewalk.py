"""Where carved files end that do not say how long they are, or say it in a
way that takes more than one look: gzip, MP3, RTF, Windows shortcuts, cabinets
and icons. And what a file's own checksums say about its content.

Each walk_* function reads the file as it goes, by read(offset, size) with
offsets from the file's start, over no more than cap bytes. It returns None
if this is not such a file, or a Walk."""
import re
import struct
import zlib

CHUNK = 64 << 10
SECTOR = 512
# Most a gzip file is inflated to while its end is looked for.
INFLATE_LIMIT = 64 << 30


class Walk:
    """length: of the file, or if partial of the part of it that is left.
    partial: why it stops before its end: "end" of what may be read, "limit"
    of what is looked at, or "not_this_file" for data that does not fit. content: "ok" if the file's own
    checksums agree with all it holds, "damaged" if its own records do not
    agree with what is there, None if it has none that were checked."""

    def __init__(self, length, content=None, partial=None, method="structure"):
        self.length = length
        self.content = content
        self.partial = partial
        self.method = method


# -- gzip ----------------------------------------------------------------------

def _gzip_header(buf):
    """The length of the member header at the start of buf, or None."""
    if len(buf) < 18 or buf[:3] != b"\x1f\x8b\x08" or buf[3] & 0xE0:
        return None
    flags, at = buf[3], 10
    if flags & 4:
        at += 2 + struct.unpack("<H", buf[10:12])[0]
    for bit in (8, 16):
        if flags & bit:
            end = buf.find(b"\0", at)
            if end < 0:
                return None
            at = end + 1
    if flags & 2:
        at += 2
    return at if at < len(buf) else None


def _gzip_member(read, start, cap, budget):
    """(where the member that starts at start ends, whether its checksum
    agrees), or (how far its data makes sense, None) if it does not end, or
    None if nothing in it can be decompressed."""
    head = read(start, min(64 << 10, cap - start))
    at = _gzip_header(head)
    if at is None:
        return None
    inflate = zlib.decompressobj(-15)
    crc, size, pos = 0, 0, start + at
    while pos < cap:
        buf = read(pos, min(CHUNK, cap - pos))
        if not buf:
            break
        i = 0
        while i < len(buf):
            # By sector, so that it is known in which one the data stops
            # making sense.
            step = min(SECTOR - (pos + i) % SECTOR, len(buf) - i)
            part = buf[i:i + step]
            try:
                while part:
                    out = inflate.decompress(part, 1 << 20)
                    part = inflate.unconsumed_tail
                    crc = zlib.crc32(out, crc)
                    size += len(out)
                    budget[0] -= len(out)
                    if inflate.eof:
                        end = pos + i + step - len(inflate.unused_data)
                        tail = read(end, 8)
                        if end + 8 > cap or len(tail) < 8:
                            return end, None
                        return end + 8, tail == struct.pack(
                            "<II", crc & 0xFFFFFFFF, size & 0xFFFFFFFF)
                    if budget[0] < 0:
                        return pos + i, None
            except zlib.error:
                return (pos + i, None) if size else None
            i += step
        pos += len(buf)
    return (min(pos, cap), None) if size else None


def walk_gzip(read, cap):
    budget = [INFLATE_LIMIT]
    got = _gzip_member(read, 0, cap, budget)
    if got is None:
        return None
    end, ok = got
    if ok is None:
        return Walk(end, partial="limit" if budget[0] < 0 else
                    "end" if end >= cap else "not_this_file")
    content = "ok" if ok else "damaged"
    # More members may follow. One that starts on a sector is another file.
    while end % SECTOR and end < cap and budget[0] > 0:
        got = _gzip_member(read, end, cap, budget)
        if got is None or got[1] is None:
            break
        end = got[0]
        if not got[1]:
            content = "damaged"
    return Walk(end, content)


# -- rich text -------------------------------------------------------------------

_RTF = re.compile(rb"\\bin(\d{1,9}) ?|\\.|[{}]|[\x00-\x08\x0e-\x1f]", re.DOTALL)
_RTF_LONGEST = 16


def walk_rtf(read, cap):
    """To the brace that closes the document's first one."""
    depth, pos = 0, 0
    while pos < cap:
        buf = read(pos, min(CHUNK, cap - pos))
        if not buf:
            break
        last = pos + len(buf) >= cap
        stop = len(buf) if last else len(buf) - _RTF_LONGEST
        i = 0
        while i < stop:
            m = _RTF.search(buf, i)
            if m is None or m.start() >= stop:
                i = stop
                break
            i = m.end()
            what = m.group()
            if m.group(1):
                i += int(m.group(1))
            elif what == b"{":
                depth += 1
            elif what == b"}":
                depth -= 1
                if depth == 0:
                    end = pos + i
                    # Windows' own editors end with a line end and a zero.
                    tail = read(end, 3)
                    if tail[:2] == b"\r\n":
                        end += 3 if tail[2:] == b"\0" else 2
                    return Walk(end)
            elif len(what) == 1:
                # A byte no RTF holds: what is before its sector is left.
                end = (pos + m.start()) // SECTOR * SECTOR
                return Walk(end, partial="not_this_file") if end else None
        pos += max(i, 1)
    return Walk(min(pos, cap), partial="end") if depth > 0 else None


# -- Windows shortcuts -------------------------------------------------------------

def walk_lnk(read, cap):
    buf = read(0, min(cap, 64 << 10))
    if len(buf) < 76:
        return None
    flags, at = struct.unpack("<I", buf[20:24])[0], 76
    if flags & 1:
        if at + 2 > len(buf):
            return None
        at += 2 + struct.unpack("<H", buf[at:at + 2])[0]
    if flags & 2:
        if at + 4 > len(buf):
            return None
        size = struct.unpack("<I", buf[at:at + 4])[0]
        if size < 28:
            return None
        at += size
    for bit in range(2, 7):
        if flags >> bit & 1:
            if at + 2 > len(buf):
                return None
            at += 2 + struct.unpack("<H", buf[at:at + 2])[0] * (
                2 if flags & 0x80 else 1)
    while at + 4 <= len(buf):
        size = struct.unpack("<I", buf[at:at + 4])[0]
        if size < 4:
            return Walk(at + 4)
        if at + 8 > len(buf) or struct.unpack(
                "<I", buf[at + 4:at + 8])[0] >> 8 != 0xA00000:
            return None
        at += size
    return None


# -- cabinets ----------------------------------------------------------------------

def cab_starts(buf, i):
    """Whether a cabinet's header stands at i: cheap, for a first look."""
    head = buf[i:i + 36]
    if len(head) < 36:
        return False
    zero1, size, zero2, files, zero3, minor, major, folders, count = \
        struct.unpack("<IIIIIBBHH", head[4:30])
    return not (zero1 or zero2 or zero3) and major == 1 and minor <= 3 and \
        folders > 0 and count > 0 and 44 <= files < size


def _xor(data):
    """The cabinet checksum of data, of any length."""
    whole, rest = len(data) & ~3, data[len(data) & ~3:]
    n = int.from_bytes(data[:whole], "little")
    words = whole // 4
    while words > 1:
        half = (words + 1) // 2
        n = (n & ((1 << 32 * half) - 1)) ^ (n >> 32 * half)
        words = half
    return n ^ int.from_bytes(rest, "big")


def walk_cab(read, cap):
    head = read(0, min(cap, 64 << 10))
    if not cab_starts(head, 0):
        return None
    size, = struct.unpack("<I", head[8:12])
    folders, _count, flags = struct.unpack("<HHH", head[26:32])
    if size > cap:
        return Walk(size)
    end, at, per_folder, per_data = size, 36, 0, 0
    if flags & 4:
        reserve, per_folder, per_data = struct.unpack("<HBB", head[36:40])
        at = 40 + reserve
        # A signature is kept after the cabinet; its place is given here.
        if reserve >= 20 and head[40:44] == b"\0\0\x10\0":
            where, length = struct.unpack("<II", head[44:52])
            if where == size and 8 <= length <= cap - size:
                sig = read(where, 2)
                if sig[:1] == b"\x30":
                    end = where + length
    for bit in (1, 2):
        for _ in range(2 if flags & bit else 0):
            stop = head.find(b"\0", at)
            if stop < 0:
                return Walk(end)
            at = stop + 1
    content = "ok"
    for _ in range(folders):
        row = head[at:at + 8]
        if len(row) < 8:
            return Walk(end, None if content == "ok" else content)
        pos, blocks, _kind = struct.unpack("<IHH", row)
        at += 8 + per_folder
        for _ in range(blocks):
            if pos + 8 + per_data > size:
                return Walk(end, "damaged")
            block = read(pos, 8 + per_data)
            if len(block) < 8:
                return Walk(end, "damaged")
            stored, packed = struct.unpack("<IH", block[:6])
            data = read(pos + len(block), packed)
            pos += len(block) + packed
            if pos > size:
                return Walk(end, "damaged")
            if not stored:
                # No checksum was made for it.
                content = None if content == "ok" else content
            elif _xor(data) ^ _xor(block[4:]) != stored:
                return Walk(end, "damaged")
    return Walk(end, content)


# -- icons -------------------------------------------------------------------------

ICON_MOST = 256


def icon_starts(buf, i):
    """Whether an icon's directory stands at i: cheap, for a first look."""
    row = buf[i + 4:i + 22]
    if len(row) < 18:
        return False
    count = row[0] | row[1] << 8
    if not 0 < count <= ICON_MOST or row[5]:
        return False
    size, where = struct.unpack("<II", row[10:18])
    return size >= 40 and where >= 6 + 16 * count


def walk_icon(read, cap):
    """An icon has no mark but four bytes, so every picture its directory
    lists must be where it says and be of the kind an icon holds."""
    head = read(0, min(cap, 6 + 16 * ICON_MOST))
    if not icon_starts(head, 0):
        return None
    count = struct.unpack("<H", head[4:6])[0]
    first = 6 + 16 * count
    if len(head) < first:
        return None
    spans = []
    for i in range(count):
        row = head[6 + 16 * i:22 + 16 * i]
        size, where = struct.unpack("<II", row[8:16])
        if row[3] or size < 40 or where < first or where + size > cap:
            return None
        start = read(where, 40)
        if start[:8] == b"\x89PNG\r\n\x1a\n":
            if start[12:16] != b"IHDR":
                return None
        else:
            if len(start) < 40:
                return None
            length, wide, high, planes, bits = struct.unpack("<IiiHH",
                                                             start[:16])
            if length != 40 or planes > 1 or \
                    bits not in (1, 4, 8, 16, 24, 32) or \
                    not 0 < wide <= 1024 or not 0 < high <= 2048 or \
                    wide % 256 != row[0]:
                return None
        spans.append((where, where + size))
    spans.sort()
    if any(a[1] > b[0] and a != b for a, b in zip(spans, spans[1:])):
        return None
    return Walk(max(b for _, b in spans))


# -- MP3 ---------------------------------------------------------------------------

_KBPS = {1: (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
         2: (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160)}
_RATES = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000),
          0: (11025, 12000, 8000)}
# Frames that must follow one another before they are taken for a song, where
# no tag says that one starts.
MP3_RUN = 8
MP3_TAG_RUN = 2


def _mp3_frame(buf, i):
    """(length, what all frames of one file share) of the layer III frame
    header at i, or None."""
    if i + 4 > len(buf) or buf[i] != 0xFF or buf[i + 1] & 0xE6 != 0xE2:
        return None
    version = buf[i + 1] >> 3 & 3
    bitrate, rate = buf[i + 2] >> 4, buf[i + 2] >> 2 & 3
    if version == 1 or not 0 < bitrate < 15 or rate == 3 or \
            buf[i + 3] & 3 == 2:
        return None
    hz = _RATES[version][rate]
    kbps = _KBPS[1 if version == 3 else 2][bitrate]
    return ((144000 if version == 3 else 72000) * kbps // hz +
            (buf[i + 2] >> 1 & 1)), (version, rate)


def _mp3_side(buf, i):
    """(where the side information of the frame at i starts, its length)."""
    mono = buf[i + 3] >> 6 == 3
    v1 = buf[i + 1] >> 3 & 3 == 3
    return (i + 4 + (0 if buf[i + 1] & 1 else 2),
            (17 if mono else 32) if v1 else (9 if mono else 17))


def mp3_starts(buf, i):
    """Whether a file could start with the audio frame at i. A frame may use
    bits left over in the ones before it; the first of a file has none."""
    got = _mp3_frame(buf, i)
    if got is None:
        return False
    at, _ = _mp3_side(buf, i)
    if at + 2 > len(buf) or buf[at]:
        return False
    if buf[i + 1] >> 3 & 3 == 3 and buf[at + 1] & 0x80:
        return False
    after = i + got[0]
    if after + 4 > len(buf):
        return True
    nxt = _mp3_frame(buf, after)
    return nxt is not None and nxt[1] == got[1]


def id3_starts(buf, i):
    head = buf[i:i + 10]
    return len(head) == 10 and head[3] in (2, 3, 4) and head[4] != 0xFF and \
        not head[5] & 0x0F and not any(b & 0x80 for b in head[6:10])


def _id3_size(head):
    return 10 + (head[6] << 21 | head[7] << 14 | head[8] << 7 | head[9]) + (
        10 if head[3] == 4 and head[5] & 0x10 else 0)


def _declared_frames(buf, i):
    """How many audio frames the file says it has, in the information frame
    most encoders write first. None if it does not say."""
    at, size = _mp3_side(buf, i)
    for off, tag in ((at + size, (b"Xing", b"Info")), (i + 36, (b"VBRI",))):
        if buf[off:off + 4] in tag:
            if tag[0] == b"VBRI":
                raw = buf[off + 14:off + 18]
            else:
                if len(buf) < off + 12 or not buf[off + 7] & 1:
                    return None
                raw = buf[off + 8:off + 12]
            return int.from_bytes(raw, "big") if len(raw) == 4 else None
    return None


def walk_mp3(read, cap):
    """Over the tag at the start, if there is one, and the audio frames as
    long as each is followed by the next."""
    head = read(0, 10)
    tagged = head[:3] == b"ID3"
    pos = 0
    if tagged:
        if not id3_starts(head, 0):
            return None
        pos = _id3_size(head)
        # Some tags are followed by zeros they do not count.
        buf = read(pos, 4096)
        skip = len(buf) - len(buf.lstrip(b"\0"))
        pos += skip if skip < len(buf) else 0
    kind, frames, declared, cut = None, 0, None, False
    base, buf = pos, read(pos, min(CHUNK, max(0, cap - pos)))
    while True:
        i = pos - base
        if i + 4 > len(buf) and pos + 4 <= cap:
            base, buf, i = pos, read(pos, min(CHUNK, cap - pos)), 0
        got = _mp3_frame(buf, i)
        if got is None or kind not in (None, got[1]):
            break
        if pos + got[0] > cap:
            cut = True
            break
        if kind is None:
            kind = got[1]
            declared = _declared_frames(buf, i)
        pos += got[0]
        frames += 1
    if frames < (MP3_TAG_RUN if tagged else MP3_RUN) and \
            not (declared and frames >= declared):
        return None
    if declared is not None:
        # The information frame is not counted by most encoders.
        declared = "ok" if frames in (declared, declared + 1) else \
            "short" if frames < declared else None
    if cut:
        return Walk(pos, partial="end")
    end = pos
    # Tags at the end: APE, Lyrics3, ID3 version 1.
    tail = read(end, 32)
    if tail[:8] == b"APETAGEX":
        size = struct.unpack("<I", tail[12:16])[0] + 32
        if size >= 64 and end + size <= cap:
            end += size
        tail = read(end, 32)
    if tail[:11] == b"LYRICSBEGIN":
        near = read(end, 8192).find(b"LYRICS200")
        if near > 0:
            end += near + 9
    if read(end, 3) == b"TAG" and end + 128 <= cap:
        end += 128
    if declared == "short":
        return Walk(end, partial="end" if end + 4 > cap else "not_this_file")
    return Walk(end, method="structure" if declared == "ok" else "frames")


# -- what a file's own checksums say ---------------------------------------------------

def content_of(ext, data, known=False):
    """"ok", "damaged" or None (nothing to check it by) for a whole PNG, ZIP
    or SQLite database. known: its checksums were found to agree already."""
    try:
        if ext == "png":
            return "ok" if known or _png_ok(data) else "damaged"
        if ext == "zip":
            return _zip_content(data, known)
        if ext == "sqlite":
            return _sqlite_content(data)
    except (struct.error, ValueError, IndexError):
        pass
    return None


def _png_ok(data):
    pos = 8
    while pos + 12 <= len(data):
        length, = struct.unpack(">I", data[pos:pos + 4])
        end = pos + 12 + length
        if end > len(data) or zlib.crc32(data[pos + 4:end - 4]) != \
                struct.unpack(">I", data[end - 4:end])[0]:
            return False
        if data[pos + 4:pos + 8] == b"IEND":
            return True
        pos = end
    return False


ZIP_INFLATE = 256 << 20


def _zip_content(data, known):
    end = data.rfind(b"PK\x05\x06")
    if end < 0:
        return None
    count, size, off = struct.unpack("<HII", data[end + 10:end + 20])
    if data[end - 20:end - 16] == b"PK\x06\x07":
        # ZIP64: its own end record comes before the locator.
        end = data.rfind(b"PK\x06\x06", 0, end)
        if end < 0:
            return "damaged"
        count, size, off = struct.unpack("<QQQ", data[end + 32:end + 56])
    if data[off:off + 4] != b"PK\x01\x02":
        # The list of what it holds is not where it says: some is missing,
        # or something else lies in between.
        return "damaged" if count else None
    at, whole, budget = off, True, ZIP_INFLATE
    for _ in range(count):
        if data[at:at + 4] != b"PK\x01\x02":
            return "damaged"
        flags, method = struct.unpack("<HH", data[at + 8:at + 12])
        crc, packed, full = struct.unpack("<III", data[at + 16:at + 28])
        n, e, c = struct.unpack("<HHH", data[at + 28:at + 34])
        lho, = struct.unpack("<I", data[at + 42:at + 46])
        at += 46 + n + e + c
        if data[lho:lho + 4] != b"PK\x03\x04":
            return "damaged"
        if flags & 1 or method not in (0, 8) or \
                0xFFFFFFFF in (packed, full, lho):
            whole = False
            continue
        if known:
            continue
        n, e = struct.unpack("<HH", data[lho + 26:lho + 30])
        body = data[lho + 30 + n + e:lho + 30 + n + e + packed]
        budget -= full
        if budget < 0:
            whole = False
            continue
        if method == 8:
            try:
                body = zlib.decompressobj(-15).decompress(body, full + 1)
            except zlib.error:
                return "damaged"
        if len(body) != full or zlib.crc32(body) != crc:
            return "damaged"
    return "ok" if whole and count else None


SQLITE_PAGES = 200000


def _sqlite_content(data):
    """"damaged" if a page that the database's own tables lead to is not one
    of a table or an index. SQLite keeps no checksum, so never "ok"."""
    from . import sqlitedb
    db = sqlitedb.open_db(data)
    if db is None:
        return None
    if db.page_count * db.page_size > len(data):
        return "damaged"
    roots, seen = [1], set()
    for row in db.schema():
        root = row.get("root")
        if isinstance(root, int) and root > 1:
            roots.append(root)
    while roots and len(seen) < SQLITE_PAGES:
        n = roots.pop()
        if n in seen:
            continue
        seen.add(n)
        buf = db.page(n)
        head = db._page_header(buf, n) if buf else None
        if head is None:
            return "damaged"
        if head["right"] is None:
            continue
        roots.append(head["right"])
        for i in range(head["cells"]):
            p = head["cell_array"] + 2 * i
            cell, = struct.unpack(">H", buf[p:p + 2])
            if cell + 4 > len(buf):
                return "damaged"
            roots.append(struct.unpack(">I", buf[cell:cell + 4])[0])
    return None


# -- files longer than a first look at them --------------------------------------------

LONG = 1 << 20
_JPEG_MARK = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]", re.DOTALL)
_JPEG_TABLES = frozenset([0xC4, 0xCC, 0xDB, 0xDD, 0xFE]) | \
    frozenset(range(0xE0, 0xF0))
_JPEG_FRAMES = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}


def walk_jpeg(read, cap):
    """By its segments, and between them by the marks that can stand in
    compressed data. Anything else there is not this picture's."""
    pos, scanned = 2, False
    while True:
        head = read(pos, 4)
        if len(head) < 2 or head[0] != 0xFF:
            return None
        mark = head[1]
        if mark == 0xFF:
            pos += 1
            continue
        if mark == 0xD9:
            return Walk(pos + 2) if scanned else None
        if len(head) < 4 or not (mark in _JPEG_TABLES or mark == 0xDA or
                                 mark in _JPEG_FRAMES and not scanned):
            return None
        size, = struct.unpack(">H", head[2:4])
        if size < 2:
            return None
        pos += 2 + size
        if mark != 0xDA:
            continue
        scanned = True
        while True:
            buf = read(pos, LONG)
            m = _JPEG_MARK.search(buf)
            if m:
                pos += m.start()
                break
            # A megabyte of compressed picture without one FF is none.
            if len(buf) < LONG or b"\xff" not in buf:
                return None
            pos += len(buf) - 1


def walk_png(read, cap):
    """By its chunks, each held against its checksum."""
    pos, data = 8, False
    while True:
        head = read(pos, 8)
        if len(head) < 8 or not head[4:].isalpha() or \
                (pos == 8) != (head[4:] == b"IHDR"):
            break
        left, = struct.unpack(">I", head[:4])
        if left > 1 << 31:
            break
        if pos + 12 + left > cap:
            return Walk(pos, partial="end") if data else None
        crc, at = zlib.crc32(head[4:]), pos + 8
        while left:
            buf = read(at, min(LONG, left))
            if not buf:
                return None
            crc = zlib.crc32(buf, crc)
            at += len(buf)
            left -= len(buf)
        if read(at, 4) != struct.pack(">I", crc & 0xFFFFFFFF):
            break
        pos = at + 4
        if head[4:] == b"IEND":
            return Walk(pos, "ok")
        data = data or head[4:] == b"IDAT"
    return Walk(pos, partial="checksum") if data else None


def walk_gif(read, cap):
    head = read(0, 13)
    if len(head) < 13:
        return None
    pos, pictures = 13, 0
    if head[10] & 0x80:
        pos += 3 * (2 << (head[10] & 7))

    def blocks(pos):
        buf, base = b"", pos
        while True:
            if pos - base >= len(buf):
                base, buf = pos, read(pos, CHUNK)
                if not buf:
                    return None
            n = buf[pos - base]
            pos += n + 1
            if not n:
                return pos

    while pos is not None:
        head = read(pos, 10)
        if head[:1] == b";":
            return Walk(pos + 1) if pictures else None
        if head[:1] == b"!":
            pos = blocks(pos + 2)
        elif head[:1] == b"," and len(head) == 10:
            pictures += 1
            pos = blocks(pos + 11 + (3 * (2 << (head[9] & 7))
                                     if head[9] & 0x80 else 0))
        else:
            return None
    return None


def walk_ole(read, cap):
    """To the last sector its allocation table uses."""
    head = read(0, 512)
    if len(head) < 512 or head[28:30] != b"\xfe\xff":
        return None
    shift, = struct.unpack("<H", head[30:32])
    if shift not in (9, 12):
        return None
    ss = 1 << shift
    per = ss // 4
    count, = struct.unpack("<I", head[44:48])
    following, chained = struct.unpack("<II", head[68:76])
    if not count or count * ss > cap:
        return None
    table = list(struct.unpack("<109I", head[76:512]))
    seen = 0
    while following not in (0xFFFFFFFF, 0xFFFFFFFE) and seen <= chained and \
            len(table) < count:
        block = read((following + 1) * ss, ss)
        if len(block) < ss:
            return None
        ids = struct.unpack("<%dI" % per, block)
        table.extend(ids[:-1])
        following = ids[-1]
        seen += 1
    table = table[:count]
    if len(table) < count:
        return None
    own = {}
    for n in table:
        own.setdefault(n // per, []).append(n % per)
    last = -1
    for i, n in enumerate(table):
        block = read((n + 1) * ss, ss)
        if len(block) < ss:
            return None
        ids = struct.unpack("<%dI" % per, block)
        # The table marks its own sectors. Where it does not, they are not
        # where the header says.
        if any(ids[j] != 0xFFFFFFFD for j in own.pop(i, ())):
            return None
        for j in range(per - 1, -1, -1):
            if ids[j] != 0xFFFFFFFF:
                last = i * per + j
                break
    return Walk((last + 2) * ss) if last >= 0 and not own else None


_BOXES = frozenset((b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide",
                    b"uuid", b"meta", b"pdin", b"moof", b"mfra", b"styp",
                    b"sidx", b"udta", b"pnot", b"PICT", b"prfl", b"junk"))


def walk_boxes(read, cap):
    """MP4 and its relatives, box by box. The index (moov) can come after the
    pictures and sound (mdat). Without one they cannot be played."""
    pos, media, index = 0, False, False
    while True:
        head = read(pos, 16)
        if len(head) < 8 or head[4:8] not in _BOXES:
            break
        size, = struct.unpack(">I", head[:4])
        if size == 1 and len(head) == 16:
            size, = struct.unpack(">Q", head[8:])
        if size < 8:
            # 0: to the end of the file, wherever that is.
            return None
        kind = head[4:8]
        media = media or kind in (b"moov", b"mdat", b"moof", b"meta")
        index = index or kind in (b"moov", b"moof", b"meta")
        pos += size
    return Walk(pos, None if index else "damaged") if media and pos > 8 \
        else None


def riff_rest(read, size):
    """Where an AVI ends that goes on in further parts after its first."""
    while True:
        head = read(size, 12)
        if head[:4] != b"RIFF" or head[8:] != b"AVIX":
            return size
        size += 8 + struct.unpack("<I", head[4:8])[0]


def length_is_sure(ext, head):
    """Whether the header that gives a very large length holds up to a second
    look: one that is damaged can state any length."""
    def u32(at):
        return struct.unpack("<I", head[at:at + 4])[0]
    try:
        if ext == "sqlite":
            return head[24:28] == head[92:96]
        if ext == "pst":
            return zlib.crc32(head[8:479], 0xFFFFFFFF) ^ 0xFFFFFFFF == u32(4)
        if ext == "reg":
            total = 0
            for at in range(0, 508, 4):
                total ^= u32(at)
            return {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(total, total) == u32(508)
        if ext == "evtx":
            return zlib.crc32(head[:120]) == u32(124)
        if ext == "bmp":
            wide, high = struct.unpack("<ii", head[18:26])
            row = (wide * struct.unpack("<H", head[28:30])[0] + 31) // 32 * 4
            return abs(u32(2) - u32(10) - row * abs(high)) < 65536
        if ext == "wav":
            return head[12:16] in (b"fmt ", b"JUNK", b"bext", b"LIST")
        if ext == "avi":
            return head[12:16] == b"LIST" and head[20:24] == b"hdrl"
        if ext == "webp":
            return head[12:15] == b"VP8"
    except struct.error:
        return False
    return True
