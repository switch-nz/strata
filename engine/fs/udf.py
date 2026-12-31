"""UDF, the filesystem of DVDs, Blu-ray discs, Windows installation images and
some USB sticks and camera cards (ECMA-167 and OSTA UDF 1.02 to 2.60).

Every structure starts with a tag that names its kind and its own address, and
carries checksums of itself. The volume is found from its anchor, at sector 256
or the end; the partition's blocks are then read in place, or through a virtual
table (discs written once), a table of replaced packets (rewritable CDs) or a
file that holds the metadata (Blu-ray and Windows Vista onwards).

An entry is known by its file entry's place: the block number in its partition
map, with the map's number above it. A name that was deleted stays in its folder
until written over, and its file entry often stays whole, so a deleted file is
listed with what its entry says. Windows blanks the way from the name to the
entry when it deletes, and leaves both: such entries are listed without a name
in a folder of their own."""
import datetime
import struct

from ..text import t as _t
from . import iso9660
from .damage import Damage, no_record
from .ranges import read_runs
from .streams import NoSuchStream

ANCHOR, PRIMARY, POINTER, PARTITION, LOGICAL, TERMINATOR, INTEGRITY = \
    2, 1, 3, 5, 6, 8, 9
FILE_SET, FILE_IDENT, ALLOC_EXTENT, INDIRECT, FILE_ENTRY, EXTENDED = \
    256, 257, 258, 259, 261, 266
MAX_DIRECTORY = 64 << 20
MAX_FILE_RUNS = 200000
MAX_STREAMS = 1000
NEAR = 64                       # blocks around an entry to look for more in
MAX_LOOKED_AT = 1 << 18
KINDS = {4: "dir", 5: "file", 6: "block", 7: "char", 9: "fifo", 10: "socket",
         12: "symlink", 249: "file"}
SHOWN_ATTRIBUTES = 0x07


def _crc_table():
    out = []
    for n in range(256):
        n <<= 8
        for _ in range(8):
            n = n << 1 ^ (0x1021 if n & 0x8000 else 0)
        out.append(n & 0xFFFF)
    return out


CRC = _crc_table()


def crc(data):
    n = 0
    for b in data:
        n = (n << 8 & 0xFFFF) ^ CRC[n >> 8 ^ b]
    return n


def tag(d, at=None):
    """The kind of structure `d` is, or None: its tag must add up, and say
    where it is if `at` is given."""
    if len(d) < 16 or sum(d[:4]) + sum(d[5:16]) & 0xFF != d[4] or not any(
            d[:16]):
        return None
    kind, = struct.unpack_from("<H", d, 0)
    if at is not None and struct.unpack_from("<I", d, 12)[0] != at:
        return None
    return kind


def whole(d):
    """Whether what the tag says it covers is as it was written."""
    want, n = struct.unpack_from("<HH", d, 8)
    return len(d) >= 16 + n and crc(d[16:16 + n]) == want


def text(b):
    """OSTA compressed Unicode: a byte that says how wide, then the text."""
    if not b:
        return ""
    if b[0] in (16, 255):
        return b[1:len(b) - (len(b) - 1) % 2].decode("utf-16-be", "replace")
    return b[1:].decode("latin-1")


def dstring(b):
    return text(b[:b[-1]]) if b and b[-1] < len(b) else ""


def when(b):
    """A time stamp, in UTC when it says what zone it is in."""
    if len(b) < 12:
        return None
    zone, year, mo, d, h, mi, s, cs, us100, us = struct.unpack_from(
        "<Hh8B", b, 0)
    if not year or not mo:
        return None
    try:
        at = datetime.datetime(year, mo, d, h, mi, min(s, 59), min(
            999999, cs * 10000 + us100 * 100 + us))
        minutes = zone & 0xFFF
        minutes -= 4096 if minutes & 0x800 else 0
        if zone >> 12 != 1 or minutes == -2047 or abs(minutes) > 1440:
            return at.isoformat()
        return (at - datetime.timedelta(minutes=minutes)).isoformat() + "Z"
    except (ValueError, OverflowError):
        return None


def detect(source, offset=0):
    """Whether a UDF volume starts here: its mark is in the recognition
    sequence at 32 KB and an anchor leads to a volume."""
    if not recognised(source, offset):
        return False
    size = max(0, (getattr(source, "size", 0) or 0) - offset)
    return _anchor(source, offset, size) is not None


def recognised(source, offset=0):
    # One structure in each 2048 bytes, or in each block of a larger size.
    for step in (2048, 4096):
        for n in range(48):
            d = source.read_at(offset + 32768 + n * step, 6)[1:6]
            if d in (b"NSR02", b"NSR03"):
                return True
            if d not in (b"CD001", b"BEA01", b"BOOT2", b"CDW02", b"TEA01"):
                break
    return False


def _anchor(source, offset, size):
    """(sector size, the anchor, its sector) of the volume."""
    for block in (2048, 512, 4096, 1024):
        last = size // block
        for n in (256, last - 1, last - 257, 512, last - 151):
            if n <= 0:
                continue
            d = source.read_at(offset + n * block, 512)
            if tag(d, n) == ANCHOR and len(d) == 512:
                return block, d, n
    return None


class Damaged(ValueError):
    pass


# Handles go to the browser as numbers, so they stay under 2 to the power of 53:
# the folder of entries that no name leads to, and one that marks an entry of
# the ISO 9660 volume on the same disc.
LOST = 1 << 50
OTHER = 1 << 51
# On a disc that is written once, an entry as it was in an earlier state of the
# disc: which one, counted back from the present, in steps of this.
STATE = 1 << 40
EARLIER = 1023 * STATE
MOST_STATES = 1000
MOST_EARLIER = 200000


class Udf:
    name = "UDF"

    def __init__(self, source):
        self.source = source
        self.size = getattr(source, "size", 0) or 0
        self.findings, self.damage = [], Damage()
        self._known = {}            # node -> parsed file entry
        self._names = {}            # node -> entry
        self._lost = None           # entries that no name leads to
        self.older = []             # (time, table) of the states before
        self.states = None          # those that differ, once looked at
        got = _anchor(source, 0, self.size)
        if got is None:
            raise ValueError(_t("udf.no_anchor"))
        self.block, anchor, _at = got
        self.maps, self.partitions, self.label_text = [], {}, ""
        self.written = self.recorded = None
        self._volume(anchor)
        self._set()

    def _say(self, words, damaged=True):
        if damaged:
            self.damage.add(words)
        if words not in self.findings and len(self.findings) < 50:
            self.findings.append(words)

    # --- the volume -------------------------------------------------------------

    def _sequence(self, at, length):
        """The descriptors of one extent, by kind: those written last."""
        out, seen, n = {}, set(), 0
        while length >= self.block and n < 4096 and at not in seen:
            seen.add(at)
            n += 1
            d = self.source.read_at(at * self.block, max(512, self.block))
            kind = tag(d, at)
            if kind is None or kind == TERMINATOR or len(d) < 512:
                break
            number, = struct.unpack_from("<I", d, 16)
            if kind == POINTER:
                length, at = struct.unpack_from("<II", d, 20)
                continue
            key = (kind, struct.unpack_from("<H", d, 22)[0]
                   if kind == PARTITION else 0)
            if key not in out or number >= out[key][0]:
                out[key] = (number, d, at)
            at += 1
            length -= self.block
        return {k: v[1] for k, v in out.items()}

    def _volume(self, anchor):
        found = {}
        for k, name in ((16, "main"), (24, "reserve")):
            length, at = struct.unpack_from("<II", anchor, k)
            got = self._sequence(at, length)
            if (LOGICAL, 0) in got:
                found = got
                if name == "reserve":
                    self._say(_t("udf.reserve"))
                break
        logical = found.get((LOGICAL, 0))
        if logical is None:
            raise ValueError(_t("udf.no_volume"))
        self.label_text = dstring(logical[84:212])
        self.block_size, = struct.unpack_from("<I", logical, 212)
        if self.block_size not in (512, 1024, 2048, 4096):
            raise ValueError(_t("udf.no_volume"))
        self.revision, = struct.unpack_from("<H", logical, 240)
        primary = found.get((PRIMARY, 0))
        if primary:
            self.recorded = when(primary[376:388])
        for (kind, number), d in found.items():
            if kind == PARTITION:
                at, count = struct.unpack_from("<II", d, 188)
                self.partitions[number] = (at * self.block,
                                           count * self.block)
        self.integrity = self._integrity(logical)
        self._maps(logical)
        # A disc that is written once leaves that as it was when it was new.
        if self.integrity is not None and not any(
                m and m[0] == "virtual" for m in self.maps) and \
                struct.unpack_from("<I", self.integrity, 28)[0] == 0:
            self._say(_t("udf.open"), False)
        self.set_at = self._long(logical, 248)

    def _integrity(self, logical):
        length, at = struct.unpack_from("<II", logical, 432)
        last = None
        for _ in range(256):
            if length < self.block:
                break
            d = self.source.read_at(at * self.block, max(512, self.block))
            if tag(d, at) != INTEGRITY or len(d) < 512:
                break
            last = d
            more, nxt = struct.unpack_from("<II", d, 32)
            if more:
                length, at = more, nxt
            else:
                length -= self.block
                at += 1
        if last is not None:
            self.written = when(last[16:28])
        return last

    def _maps(self, logical):
        length, count = struct.unpack_from("<II", logical, 264)
        table, i = logical[440:440 + length], 0
        waiting = []
        while i + 2 <= len(table) and len(self.maps) < min(count, 64):
            kind, n = table[i], table[i + 1]
            m = table[i:i + n]
            if n < 6 or len(m) < n:
                break
            i += n
            if kind == 1:
                self.maps.append(("plain", struct.unpack_from(
                    "<H", m, 4)[0]))
                continue
            name = m[5:28].rstrip(b"\0") if n >= 64 else b""
            number = struct.unpack_from("<H", m, 38)[0] if n >= 64 else 0
            self.maps.append(None)
            waiting.append((len(self.maps) - 1, name, number, m))
        for at, name, number, m in waiting:
            try:
                if name == b"*UDF Virtual Partition":
                    self.maps[at] = self._virtual(number)
                elif name == b"*UDF Sparable Partition":
                    self.maps[at] = self._sparable(number, m)
                elif name == b"*UDF Metadata Partition":
                    self.maps[at] = self._metadata(number, m)
            except Damaged:
                pass
            if self.maps[at] is None:
                self._say(_t("udf.map") % name.decode("ascii", "replace"))

    def _beneath(self, number):
        for n, m in enumerate(self.maps):
            if m and m[0] in ("plain", "spared") and m[1] == number:
                return n
        self.maps.append(("plain", number))
        return len(self.maps) - 1

    def _sparable(self, number, m):
        packet, tables, _r, size = struct.unpack_from("<HBBI", m, 40)
        moved = {}
        for k in range(min(tables, 4)):
            at, = struct.unpack_from("<I", m, 48 + 4 * k)
            d = self.source.read_at(at * self.block, min(max(size, 512),
                                                         1 << 20))
            if tag(d, at) is None or len(d) < 512 or d[17:40].rstrip(b"\0") != \
                    b"*UDF Sparing Table":
                continue
            count, = struct.unpack_from("<H", d, 48)
            for i in range(min(count, (len(d) - 56) // 8)):
                was, now = struct.unpack_from("<II", d, 56 + 8 * i)
                if was < 0xFFFFFFF0:
                    moved[was] = now
            break
        return ("spared", number, max(packet, 1), moved)

    def _virtual(self, number):
        """The table is the last file entry written to the disc."""
        start, size = self.partitions.get(number, (0, 0))
        below = self._beneath(number)
        end = min(start + size, self.size) if size else self.size
        for n in range(1, 700):
            at = end - n * self.block_size
            if at < start:
                break
            got = self._table(below, start, (at - start) // self.block_size)
            if got is None:
                continue
            # Each table says where the one before it is.
            back, seen = got[2], set()
            while back != 0xFFFFFFFF and back not in seen and \
                    len(seen) < MOST_STATES:
                seen.add(back)
                old = self._table(below, start, back)
                if old is None:
                    self._say(_t("udf.states_end"), False)
                    break
                self.older.append(old[:2])
                back = old[2]
            self.written = got[0] or self.written
            return ("virtual", below, got[1])
        return None

    def _table(self, below, start, where):
        """(when it was written, the table, where the one before is) of the
        virtual table whose file entry is in a block, or None."""
        d = self.source.read_at(start + where * self.block_size,
                                self.block_size)
        if tag(d, where) not in (FILE_ENTRY, EXTENDED) or \
                len(d) < self.block_size or d[16 + 11] not in (0, 248):
            return None
        icb = self._parse(d, below)
        data = self._content(icb, 0, min(icb["size"], 64 << 20))
        back = 0xFFFFFFFF
        if d[16 + 11] == 248:                          # UDF 2.00 onwards
            head, = struct.unpack_from("<H", data, 0) if len(data) > 2 \
                else (0,)
            if 136 <= head <= len(data):
                back, = struct.unpack_from("<I", data, 132)
            data = data[head:]
        else:                                          # UDF 1.50
            if data[-36 + 1:-36 + 24].rstrip(b"\0") != \
                    b"*UDF Virtual Alloc Tbl":
                return None
            back, = struct.unpack("<I", data[-4:])
            data = data[:-36]
        return icb["modified"], struct.unpack(
            "<%dI" % (len(data) // 4), data[:len(data) // 4 * 4]), back

    def _metadata(self, number, m):
        below = self._beneath(number)
        for n, at in enumerate(struct.unpack_from("<II", m, 40)):
            try:
                icb = self._icb(below << 32 | at)
            except Damaged:
                continue
            if n:
                self._say(_t("udf.mirror"))
            return ("inside", self._runs(icb))
        return None

    def place(self, number, block):
        """Where in the image a block of a partition map is, or None."""
        m = self.maps[number] if number < len(self.maps) else None
        if m is None:
            return None
        if m[0] == "virtual":
            if block >= len(m[2]) or m[2][block] == 0xFFFFFFFF:
                return None
            return self.place(m[1], m[2][block])
        if m[0] == "inside":
            pos = block * self.block_size
            for r in m[1]:
                if pos < r["length"]:
                    return None if r["sparse"] else r["offset"] + pos
                pos -= r["length"]
            return None
        if m[1] not in self.partitions:
            return None
        start, size = self.partitions[m[1]]
        if size and block * self.block_size >= size:
            return None
        if m[0] == "spared":
            packet = block // m[2] * m[2]
            if packet in m[3]:
                return (m[3][packet] + block - packet) * self.block
        return start + block * self.block_size

    # --- file entries -----------------------------------------------------------

    @staticmethod
    def _long(d, at):
        """A long allocation descriptor: (length, kind, node)."""
        length, block, part = struct.unpack_from("<IIH", d, at)
        return length & 0x3FFFFFFF, length >> 30, part << 32 | block

    def _read_block(self, node):
        at = self.place(node >> 32, node & 0xFFFFFFFF)
        d = b"" if at is None else self.source.read_at(at, self.block_size)
        return d if len(d) == self.block_size else b""

    def _icb(self, node):
        """The file entry at `node`, checked and taken apart."""
        icb = self._known.get(node)
        if icb is None:
            at, d, seen = node, self._read_block(node), set()
            # On a disc that is written once, a new entry is made for each
            # change, and the block after an entry leads to the next.
            while len(d) > 22 and d[20:22] == b"\0\x10" and at not in seen:
                seen.add(at)
                b = self._read_block(at + 1)
                if tag(b, at + 1 & 0xFFFFFFFF) != INDIRECT:
                    break
                to = self._long(b, 36)[2]
                more = self._read_block(to)
                if tag(more, to & 0xFFFFFFFF) not in (FILE_ENTRY, EXTENDED):
                    break
                at, d = to, more
            if tag(d, at & 0xFFFFFFFF) not in (FILE_ENTRY, EXTENDED):
                raise Damaged(node)
            icb = self._parse(d, at >> 32)
            icb["node"] = at
            if len(self._known) > 200000:
                self._known.clear()
            self._known[node] = icb
        return icb

    def _parse(self, d, part):
        extended = struct.unpack_from("<H", d, 0)[0] == EXTENDED
        flags, uid, gid, perms, links = struct.unpack_from("<HIIIH", d, 34)
        size, = struct.unpack_from("<Q", d, 56)
        icb = {"kind": d[27], "flags": flags, "uid": uid, "gid": gid,
               "perms": perms, "links": links, "size": size, "part": part,
               "whole": whole(d), "created": None}
        if extended:
            times, base = 80, 216
            icb["accessed"], icb["modified"], icb["created"], \
                icb["changed"] = (when(d[times + 12 * k:]) for k in range(4))
            icb["streams"] = self._long(d, 152)
            icb["unique"], a, b = struct.unpack_from("<QII", d, 200)
        else:
            times, base = 72, 176
            icb["accessed"], icb["modified"], icb["changed"] = (
                when(d[times + 12 * k:]) for k in range(3))
            icb["streams"] = (0, 0, 0)
            icb["unique"], a, b = struct.unpack_from("<QII", d, 160)
        icb["more"] = d[base:base + a]
        icb["area"], icb["at"] = d[base + a:base + a + b], base + a
        if icb["created"] is None:
            icb["created"] = self._created(icb["more"])
        return icb

    @staticmethod
    def _created(more):
        """When the file was made, from the extended attribute for it."""
        i = 24
        while i + 48 <= len(more):
            kind, _s, _r, n = struct.unpack_from("<IB3sI", more, i)
            if kind == 5 and n >= 48 and more[i + 20] & 1:
                return when(more[i + 36:i + 48])
            if n < 12:
                break
            i += n
        return None

    def _descriptors(self, icb):
        """(bytes, kind, node) of each extent, wherever it is listed."""
        form, area = icb["flags"] & 7, icb["area"]
        step = {0: 8, 1: 16, 2: 20}.get(form)
        if step is None:
            return
        seen, i, count = set(), 0, 0
        while i + step <= len(area) and count < MAX_FILE_RUNS:
            count += 1
            if form == 0:
                length, block = struct.unpack_from("<II", area, i)
                got = (length & 0x3FFFFFFF, length >> 30,
                       icb["part"] << 32 | block)
            elif form == 1:
                got = self._long(area, i)
            else:
                length, _a, _b, block, part = struct.unpack_from(
                    "<IIIIH", area, i)
                got = (length & 0x3FFFFFFF, length >> 30, part << 32 | block)
            i += step
            if not got[0]:
                return
            if got[1] == 3:             # the list goes on in a block elsewhere
                if got[2] in seen:
                    return
                seen.add(got[2])
                d = self._read_block(got[2])
                if tag(d, got[2] & 0xFFFFFFFF) != ALLOC_EXTENT:
                    self._say(_t("udf.extents_damaged"))
                    return
                n, = struct.unpack_from("<I", d, 20)
                area, i = d[24:24 + n], 0
                continue
            yield got

    def _runs(self, icb):
        out, left, size = [], icb["size"], self.block_size
        for length, kind, node in self._descriptors(icb):
            if left <= 0 or len(out) >= MAX_FILE_RUNS:
                break
            full = -(-length // size) * size
            used, sparse = min(length, left), kind != 0
            left -= used
            part, block = node >> 32, node & 0xFFFFFFFF
            if sparse:
                out.append({"offset": 0, "length": full, "used": used,
                            "sparse": True})
                continue
            m = self.maps[part] if part < len(self.maps) else None
            # In one piece on a plain partition; elsewhere block by block.
            step = full if m and m[0] == "plain" else size
            for pos in range(0, full, step):
                if self.size and pos > self.size:
                    break
                at = self.place(part, block + pos // size)
                n = max(0, min(step, used - pos))
                last = out[-1] if out else None
                if at is None:
                    self._say(_t("udf.outside"))
                    out.append({"offset": 0, "length": step, "used": n,
                                "sparse": True})
                elif last and pos and not last["sparse"] and \
                        last["offset"] + last["length"] == at:
                    last["length"] += step
                    last["used"] += n
                else:
                    out.append({"offset": at, "length": step, "used": n,
                                "sparse": False})
        return out

    def _content(self, icb, off, length):
        length = min(length, max(0, icb["size"] - off))
        if length <= 0 or off < 0:
            return b""
        if icb["flags"] & 7 == 3:
            return icb["area"][off:off + length]
        got = read_runs(self.source, [dict(r, length=r["used"])
                                      for r in self._runs(icb)], off, length)
        # Past the last extent there is nothing written.
        return got.ljust(length, b"\0")

    # --- folders ----------------------------------------------------------------

    def _set(self):
        _length, _kind, node = self.set_at
        d = self._read_block(node)
        if tag(d, node & 0xFFFFFFFF) != FILE_SET:
            raise ValueError(_t("udf.no_volume"))
        self.root_node = self._long(d, 400)[2]
        self.system_streams = self._long(d, 464) if len(d) >= 480 \
            else (0, 0, 0)
        try:
            self._icb(self.root_node)
        except Damaged:
            self._say(_t("udf.root_damaged"))

    def _identifiers(self, icb):
        """Each name in a folder: (flags, name, node of its file entry)."""
        size = icb["size"]
        if size > MAX_DIRECTORY:
            self._say(_t("udf.big_directory"))
            size = MAX_DIRECTORY
        data, i = self._content(icb, 0, size), 0
        while i + 38 <= len(data):
            d = data[i:i + 38]
            if tag(d) != FILE_IDENT:
                self._say(_t("udf.directory_damaged"))
                # The next one that is sound. A damaged size can add millions of
                # empty bytes, so they are searched and not stepped through.
                i = data.find(b"\1\1", i + 4)
                while i >= 0 and (i % 4 or
                                  tag(data[i:i + 38]) != FILE_IDENT):
                    i = data.find(b"\1\1", i + 1)
                if i < 0:
                    return
                continue
            flags, n = d[18], d[19]
            use, = struct.unpack_from("<H", d, 36)
            name = data[i + 38 + use:i + 38 + use + n]
            yield flags, name, self._long(d, 20)[2]
            i += (38 + use + n + 3) // 4 * 4

    def _link(self, icb):
        d, i, out = self._content(icb, 0, 65536), 0, []
        while i + 4 <= len(d):
            kind, n = d[i], d[i + 1]
            if kind == 2 or kind == 1 and not n:
                out = [""]
            elif kind in (3, 4):
                out.append(".." if kind == 3 else ".")
            elif kind == 5:
                out.append(text(d[i + 4:i + 4 + n]))
            i += 4 + n
        return "/".join(out) if out != [""] else "/"

    @staticmethod
    def _mode(kind, perms, flags):
        # Five bits for each of other, group and owner: x, w, r and two more.
        out = {"dir": "d", "symlink": "l", "block": "b", "char": "c",
               "fifo": "p", "socket": "s"}.get(kind, "-")
        for shift in (10, 5, 0):
            p = perms >> shift
            out += ("r" if p & 4 else "-") + ("w" if p & 2 else "-") + (
                "x" if p & 1 else "-")
        return out

    def _entry(self, flags, raw, node, path, gone):
        e = {"name": (text(raw) or "<unnamed>").replace("/", ":"),
             "inode": node, "deleted": bool(flags & 4) or gone,
             "is_dir": bool(flags & 2), "type": "dir" if flags & 2 else "file",
             "size": 0, "created": None, "modified": None, "accessed": None,
             "changed": None, "id": "udf:%d" % node, "system": False,
             "attributes": ["hidden"] if flags & 1 else []}
        e["path"] = path.rstrip("/") + "/" + e["name"]
        try:
            icb = self._icb(node)
        except Damaged:
            # The name is left and what it named is not.
            e["inode"], e["id"] = -node - 1, "udf:-%d" % (node + 1)
            return e
        kind = KINDS.get(icb["kind"], "file")
        if (kind == "dir") != e["is_dir"] and e["deleted"]:
            e["inode"], e["id"] = -node - 1, "udf:-%d" % (node + 1)
            return e                    # the block is another file's now
        e.update(is_dir=kind == "dir", type=kind, links=icb["links"],
                 uid=icb["uid"], gid=icb["gid"],
                 mode=self._mode(kind, icb["perms"], icb["flags"]),
                 size=icb["size"] if kind == "file" else 0)
        for key in ("created", "modified", "accessed", "changed"):
            e[key] = icb[key]
        if kind == "symlink":
            e["link_target"] = self._link(icb)
        named = self._streams(icb)
        if named:
            e["streams"] = [{"name": n, "size": s["size"]}
                            for n, s in named.items()]
        return e

    def _streams(self, icb):
        """{name: file entry} of the named streams of a file or folder."""
        out = {}
        if not icb["streams"][0]:
            return out
        try:
            folder = self._icb(icb["streams"][2])
            if folder["kind"] != 13:
                raise Damaged(icb["streams"][2])
            for flags, raw, child in self._identifiers(folder):
                if not flags & 12 and len(out) < MAX_STREAMS:
                    out[text(raw) or "<unnamed>"] = self._icb(child)
        except Damaged:
            self._say(_t("udf.streams_damaged"))
        return out

    # --- entries that no name leads to ------------------------------------------

    def _reached(self):
        """The place of every file entry that a name leads to, a deleted one
        included, and of every folder of streams and stream."""
        out, stack, seen = set(), [self.root_node], set()
        if self.system_streams[0]:
            stack.append(self.system_streams[2])
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            try:
                icb = self._icb(node)
            except Damaged:
                continue
            out.update((node, icb["node"]))
            if icb["streams"][0]:
                stack.append(icb["streams"][2])
            if icb["kind"] in (4, 13):
                stack.extend(child for _f, _n, child in
                             self._identifiers(icb))
        return out

    def _look(self):
        """Fill `_lost`. A volume with a metadata partition keeps its entries
        in it; elsewhere they are looked for around the ones there are, since
        reading every block of the volume would take too long."""
        self._lost = []
        reached, looked, found = self._reached(), set(), {}
        todo = []
        for number, m in enumerate(self.maps):
            if m and m[0] == "inside":
                blocks = sum(r["length"] for r in m[1]) // self.block_size
                todo.append((number, range(min(blocks, MAX_LOOKED_AT))))
        within = {number for number, _r in todo}

        def around(node):
            number, block = node >> 32, node & 0xFFFFFFFF
            m = self.maps[number] if number < len(self.maps) else None
            if m and m[0] in ("plain", "spared") and number not in within:
                todo.append((number, range(max(0, block - NEAR),
                                           block + NEAR + 1)))
        for node in sorted(reached):
            around(node)
        while todo:
            number, blocks = todo.pop()
            for block in blocks:
                node = number << 32 | block
                if node in looked:
                    continue
                if len(looked) >= MAX_LOOKED_AT:
                    self._say(_t("udf.lost_many"), False)
                    todo = []
                    break
                looked.add(node)
                if node in reached:
                    continue
                d = self._read_block(node)
                if tag(d, block) not in (FILE_ENTRY, EXTENDED) or \
                        not whole(d) or d[27] not in KINDS or d[27] > 13:
                    continue
                found[node] = d[27]
                around(node)
        # What a folder without a name holds is listed inside it.
        inside = set()
        for node, kind in found.items():
            if kind == 4:
                try:
                    inside.update(child for flags, _n, child in
                                  self._identifiers(self._icb(node))
                                  if not flags & 8 and child != node)
                except Damaged:
                    continue
        self._lost = [n for n in sorted(found) if n not in inside]

    def _lost_entry(self, node, path):
        name = _t("udf.lost_name") % (node & 0xFFFFFFFF)
        try:
            folder = self._icb(node)["kind"] == 4
        except Damaged:
            folder = False
        e = self._entry(4 | (2 if folder else 0), b"", node, path, True)
        e["name"], e["path"] = name, path.rstrip("/") + "/" + name
        self._names[node] = e
        return e

    def _lost_folder(self, path):
        name = _t("udf.lost_folder")
        return {"name": name, "path": path.rstrip("/") + "/" + name,
                "inode": LOST, "is_dir": True, "deleted": False,
                "type": "dir", "size": 0, "created": None, "modified": None,
                "accessed": None, "changed": None, "attributes": [],
                "virtual": True, "id": "udf:%d" % LOST}

    # --- earlier states of a disc that is written once --------------------------

    def _tree(self):
        """(path, node, whether it is a folder, where its file entry is) of
        all that names lead to, a folder after what it holds."""
        stack, seen = [("", self.root_node, None)], set()
        while stack:
            path, node, last = stack.pop()
            if last is not None:
                yield path, node, True, last
                continue
            if node in seen:
                continue
            seen.add(node)
            try:
                icb = self._icb(node)
            except Damaged:
                continue
            at = self.place(icb["node"] >> 32, icb["node"] & 0xFFFFFFFF)
            if icb["kind"] != 4:
                yield path, node, False, at
                continue
            stack.append((path, node, at))
            stack.extend((path + "/" + text(raw), child, None)
                         for flags, raw, child in self._identifiers(icb)
                         if not flags & 12)

    def _states(self):
        """Fill `states`: for each earlier state with something that no later
        one has, (when, the volume as it was, the nodes to show)."""
        if self.states is not None:
            return self.states
        self.states = []
        if not self.older:
            return self.states
        at = next(n for n, m in enumerate(self.maps)
                  if m and m[0] == "virtual")
        blocks = set(self.maps[at][2])
        rows = list(self._tree())
        places, self._now = {r[3] for r in rows}, {r[0] for r in rows}
        paths, count = set(self._now), 0
        for stamp, table in self.older:
            if blocks.issuperset(table):
                continue
            blocks.update(table)
            view = Udf.__new__(Udf)
            view.__dict__.update(self.__dict__)
            view.maps = list(self.maps)
            view.maps[at] = ("virtual", self.maps[at][1], table)
            view._known, view._names, view._lost = {}, {}, []
            view.older, view.states = [], []
            view.findings, view.damage = [], Damage()
            try:
                view._set()
            except ValueError:
                continue
            keep, holds, new = set(), set(), []
            for path, node, folder, place in view._tree():
                new.append((path, place))
                if (path not in paths or path in holds) if folder else \
                        place not in places:
                    keep.add(node)
                    count += 1
                    if path:
                        holds.add(path.rpartition("/")[0])
            places.update(p for _n, p in new)
            paths.update(n for n, _p in new)
            if keep:
                self.states.append((stamp, view, keep))
            if count > MOST_EARLIER:
                self._say(_t("udf.states_many"), False)
                break
        return self.states

    def _made_up(self, name, node, path, stamp=None):
        return {"name": name, "path": path.rstrip("/") + "/" + name,
                "inode": node, "is_dir": True, "deleted": False,
                "type": "dir", "size": 0, "created": None, "modified": stamp,
                "accessed": None, "changed": None, "attributes": [],
                "virtual": True, "id": "udf:%d" % node}

    def _state_folder(self, n, path):
        stamp = self._states()[n][0]
        name = _t("udf.state_name") % (n + 1, (stamp or "").replace(
            ":", ".").replace("T", " ")[:19] or _t("udf.state_no_time"))
        return self._made_up(name, (n + 1) * STATE + STATE - 1, path, stamp)

    def _was(self, node):
        """(number of the state, the volume then, the node in it) of an entry
        of an earlier state, or None."""
        if node is None or not STATE <= node < EARLIER:
            return None
        n, inner = divmod(node, STATE)
        if n > len(self._states()):
            return None
        return n - 1, self.states[n - 1][1], inner

    def _list_state(self, node, path):
        got = self._was(node)
        if got is None:
            return []
        n, view, inner = got
        keep, out = self.states[n][2], []
        if inner == STATE - 1:
            inner = view.root_node
        for e in view.listdir(inner, path):
            if e["deleted"] or e["inode"] not in keep:
                continue
            node = (n + 1) * STATE + e["inode"]
            e = dict(e, inode=node, id="udf:%d" % node, deleted=True)
            self._names[node] = e
            out.append(e)
        return out

    def _stat_state(self, entry, got):
        n, view, inner = got
        if inner == STATE - 1:
            return {"filesystem": self.name, "note": _t("udf.state_note")}
        info = view.stat(dict(entry, inode=inner, deleted=False))
        # The path below the folders made for the state.
        was = "/" + (entry.get("path") or "").lstrip("/").partition(
            "/")[2].partition("/")[2]
        info["recovery"] = _t("udf.state_file") % (
            self.states[n][0] or _t("udf.state_no_time"),
            _t("udf.state_replaced" if was in self._now else
               "udf.state_gone"))
        return info

    # --- folders as they are listed ---------------------------------------------

    def listdir(self, node=None, path="/"):
        node = self.root_node if node is None else node
        if node < 0:
            return []
        if node == EARLIER:
            return [self._state_folder(n, path)
                    for n in range(len(self._states()))]
        if STATE <= node < EARLIER:
            return self._list_state(node, path)
        if node == LOST:
            if self._lost is None:
                self._look()
            return [self._lost_entry(n, path) for n in self._lost]
        try:
            icb = self._icb(node)
        except Damaged:
            return []
        if icb["kind"] not in (4, 13):
            return []
        gone = self._names.get(node, {}).get("deleted", False)
        out = []
        live = set()
        for flags, raw, child in self._identifiers(icb):
            if flags & 8 or child == node:
                continue                # its parent
            e = self._entry(flags, raw, child, path, gone)
            if not e["deleted"]:
                live.add(e["inode"])
            out.append(e)
        # A deleted name whose file entry another name has: renamed here.
        for e in out:
            if e["inode"] >= 0 and (e["inode"] not in self._names or
                                    not e["deleted"]):
                self._names[e["inode"]] = e
        out = [e for e in out if not (e["deleted"] and e["inode"] in live)]
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        if node == self.root_node:
            if self._lost is None:
                self._look()
            if self._lost:
                out.insert(0, self._lost_folder(path))
            if self._states():
                out.insert(0, self._made_up(_t("udf.states_folder"), EARLIER,
                                            path))
        return out

    # --- the reader's interface -------------------------------------------------

    def _of(self, entry):
        node = entry.get("inode")
        if node is None or node < 0 or node >= STATE:
            return None
        try:
            return self._icb(node)
        except Damaged:
            return None

    def entry_by_node(self, node):
        if node == LOST:
            return self._lost_folder("/")
        if node == EARLIER:
            return self._made_up(_t("udf.states_folder"), EARLIER, "/") \
                if self._states() else None
        if node in self._names:
            return dict(self._names[node])
        got = self._was(node)
        if got is not None or node >= STATE:
            if got is None:
                return None
            if got[2] == STATE - 1:
                return self._state_folder(
                    got[0], "/" + _t("udf.states_folder"))
            e = got[1].entry_by_node(got[2])
            return e and dict(e, inode=node, id="udf:%d" % node, deleted=True)
        try:
            icb = self._icb(node)
        except Damaged:
            return None
        e = self._entry(2 if icb["kind"] == 4 else 0, b"", node, "/", False)
        e["name"] = e["path"] = None
        return {k: v for k, v in e.items() if v is not None}

    def runs(self, entry):
        got = self._was(entry.get("inode"))
        if got is not None:
            return got[1].runs(dict(entry, inode=got[2]))
        icb = self._of(entry)
        if icb is None or icb["flags"] & 7 == 3:
            return []
        return self._runs(icb)

    def read_range(self, entry, off, length, stream=""):
        got = self._was(entry.get("inode"))
        if got is not None:
            return got[1].read_range(dict(entry, inode=got[2]), off, length,
                                     stream)
        icb = self._of(entry)
        if stream:
            named = self._streams(icb) if icb else {}
            if stream not in named:
                raise NoSuchStream(entry.get("name"), stream, named)
            return self._content(named[stream], off, length)
        if icb is None:
            return no_record(entry)
        if icb["kind"] == 4:
            return b""
        return self._content(icb, off, length)

    def read_file(self, entry, max_bytes=None, stream=""):
        got = self._was(entry.get("inode"))
        if got is not None:
            return got[1].read_file(dict(entry, inode=got[2]), max_bytes,
                                    stream)
        icb = self._of(entry)
        size = icb["size"] if icb else 0
        if stream and icb:
            size = self._streams(icb).get(stream, icb)["size"]
        return self.read_range(entry, 0, size if max_bytes is None
                               else min(size, max_bytes), stream)

    def slack(self, entry):
        runs = self.runs(entry)
        if not runs or runs[-1]["sparse"] or \
                runs[-1]["length"] == runs[-1]["used"]:
            return None
        r = runs[-1]
        return {"offset": r["offset"] + r["used"],
                "length": r["length"] - r["used"]}

    def stat(self, entry):
        info = {"filesystem": self.name, "cluster_size": self.block_size}
        if entry.get("inode") == LOST:
            info["note"] = _t("udf.lost_note")
            return info
        if entry.get("inode") == EARLIER:
            info["note"] = _t("udf.states_note")
            return info
        got = self._was(entry.get("inode"))
        if got is not None:
            return self._stat_state(entry, got)
        icb, notes = self._of(entry), []
        if icb is None:
            info["note"] = _t("udf.only_name")
            return info
        node = icb["node"]
        at = self.place(node >> 32, node & 0xFFFFFFFF)
        info["record_offset"] = at
        if icb["flags"] & 7 == 3:
            notes.append(_t("udf.embedded"))
            if at is not None and icb["size"]:
                info["runs"] = [{"offset": at + icb["at"], "sparse": False,
                                 "length": icb["size"], "used": icb["size"]}]
        elif not entry.get("is_dir"):
            info["runs"], info["slack"] = self._runs(icb), self.slack(entry)
        if not icb["whole"]:
            notes.append(_t("udf.crc"))
        named = self._streams(icb)
        if named:
            info["streams"] = ([] if icb["kind"] == 4 else [
                {"name": "", "size": icb["size"], "default": True}]) + [
                    {"name": n, "size": s["size"], "default": False,
                     "resident": s["flags"] & 7 == 3}
                    for n, s in named.items()]
        if entry.get("deleted"):
            info["recovery"] = _t("udf.deleted" if icb["size"] else
                                  "udf.emptied")
        for key in ("mode", "uid", "gid", "links", "link_target"):
            if entry.get(key) is not None:
                info[key] = entry[key]
        if notes:
            info["note"] = " ".join(notes)
        return info

    def label(self):
        return self.label_text or None

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        return {
            "type": self.name, "label": self.label(),
            "cluster_size": self.block_size,
            "bytes_per_sector": self.block,
            "revision": "%x.%02x" % (self.revision >> 8, self.revision & 255),
            "created": self.recorded, "modified": self.written,
            "partitions": [{"offset": a, "size": n} for a, n in
                           self.partitions.values()],
            "states": len(self.older) + 1 if self.older else None,
            "findings": list(self.findings),
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        first = min([a for a, _n in self.partitions.values()] or [0])
        out, stack, seen = [(0, first)], [self.root_node], set()
        for m in self.maps:
            if m and m[0] == "inside":
                out.extend((r["offset"], r["offset"] + r["length"])
                           for r in m[1] if not r["sparse"])
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            try:
                icb = self._icb(node)
            except Damaged:
                continue
            node = icb["node"]
            at = self.place(node >> 32, node & 0xFFFFFFFF)
            out.append((at, at + self.block_size))
            if icb["flags"] & 7 != 3:
                out.extend((r["offset"], r["offset"] + r["length"])
                           for r in self._runs(icb) if not r["sparse"])
            if icb["streams"][0]:
                stack.append(icb["streams"][2])
            if icb["kind"] in (4, 13):
                stack.extend(child for flags, _name, child in
                             self._identifiers(icb) if not flags & 12)
        return out




class Bridge(Udf):
    """A disc with an ISO 9660 volume over the same files as the UDF one, as
    video DVDs and installation discs have. Windows and Macs show the UDF
    names. Files that only the ISO 9660 volume lists are in a folder of their
    own at the root."""

    def __init__(self, source):
        super().__init__(source)
        self.iso = iso9660.Iso9660(source)
        self._only = None           # node of a folder -> the entries to show
        if not self.label_text:
            self.label_text = self.iso.label() or ""

    def _extra(self):
        if self._only is not None:
            return
        self._only = only = {}
        places, stack, seen = set(), [self.root_node], set()
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            for e in super().listdir(node, "/"):
                if e["is_dir"]:
                    stack.append(e["inode"])
                elif not e["deleted"]:
                    places.update(r["offset"] for r in self.runs(e)[:1])

        def look(node, path):
            keep = []
            for e in self.iso.listdir(node, path):
                if e["is_dir"]:
                    e["inside"] = look(e["oid"], e["path"])
                    if not e["inside"]:
                        continue
                    only[OTHER | e["oid"]] = e.pop("inside")
                elif not e["size"] or \
                        self.iso.runs(e)[0]["offset"] in places:
                    continue
                e["inode"] = OTHER | e.pop("oid")
                keep.append(e)
            return keep
        kept = look(0, "/" + _t("iso.folder_names") % "ISO 9660")
        if kept:
            only[OTHER] = kept

    def listdir(self, node=None, path="/"):
        node = self.root_node if node is None else node
        self._extra()
        if node >= OTHER:
            return [dict(e, path=path.rstrip("/") + "/" + e["name"])
                    for e in self._only.get(node, ())]
        out = super().listdir(node, path)
        if node == self.root_node and OTHER in self._only:
            name = _t("iso.folder_names") % "ISO 9660"
            out.insert(0, {
                "name": name, "path": path.rstrip("/") + "/" + name,
                "inode": OTHER, "is_dir": True, "deleted": False,
                "type": "dir", "size": 0, "created": None, "modified": None,
                "accessed": None, "changed": None, "attributes": [],
                "virtual": True, "id": "udf:%d" % OTHER})
        return out

    def _theirs(self, entry):
        """The entry as the ISO 9660 reader has it, if it is one of its."""
        node = entry.get("inode")
        return dict(entry, oid=node ^ OTHER) if (node or 0) >= OTHER else None

    def entry_by_node(self, node):
        if node < OTHER:
            return super().entry_by_node(node)
        e = self.iso.entry_by_node(node ^ OTHER)
        if e:
            e["inode"] = OTHER | e.pop("oid")
        return e

    def runs(self, entry):
        e = self._theirs(entry)
        return self.iso.runs(e) if e else super().runs(entry)

    def read_range(self, entry, off, length, stream=""):
        e = self._theirs(entry)
        return self.iso.read_range(e, off, length, stream) if e else \
            super().read_range(entry, off, length, stream)

    def read_file(self, entry, max_bytes=None, stream=""):
        e = self._theirs(entry)
        return self.iso.read_file(e, max_bytes, stream) if e else \
            super().read_file(entry, max_bytes, stream)

    def slack(self, entry):
        e = self._theirs(entry)
        return self.iso.slack(e) if e else super().slack(entry)

    def stat(self, entry):
        if entry.get("inode") == OTHER:
            return {"filesystem": self.name, "note": _t("iso.folder_note")}
        e = self._theirs(entry)
        return self.iso.stat(e) if e else super().stat(entry)

    def allocated_extents(self):
        return super().allocated_extents() + self.iso.allocated_extents()


def open_volume(source):
    if iso9660.detect(source):
        try:
            return Bridge(source)
        except (ValueError, struct.error):
            pass
    return Udf(source)
