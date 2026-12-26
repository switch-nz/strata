"""EROFS: the read-only file system of Android's system partitions, and of
container and appliance images. Read from the layout in the kernel's
fs/erofs/erofs_fs.h; how compressed files are mapped follows fs/erofs/zmap.c.

An inode has a number that is its place, in units of 32 bytes. A file is in
whole blocks, with its end often right after the inode; or in chunks that
files can share; or compressed. A compressed file is cut in pieces of any
length ("extents"), each packed into whole blocks, and has an index that says
for each 4 KB of the file whether a piece begins there. The end of a file can
be kept beside the index, or with those of other files in one hidden file.

Nothing is changed or deleted on such a volume once it is made."""

import base64
import collections
import datetime
import lzma
import stat as statmod
import struct
import zlib

from ..snappy import CorruptStream, lz4_block_decompress
from ..vhdx import crc32c
from ..zstd import zstd_decompress
from .damage import Damage, no_record
from .ext4 import BAD_FOLDER, BAD_INODE, BAD_MAP, BAD_XATTR, OUTSIDE
from .streams import UnsupportedStream

SUPER = 1024
MAGIC = b"\xE2\xE1\xF5\xE0"

C_CHECKSUM = 1                          # feature_compat
PADDED, CONFIGS, CHUNKED, DEVICES, INLINE_ENDS, FRAGMENTS, PREFIXES = (
    1, 2, 4, 8, 0x10, 0x20, 0x40)       # feature_incompat
KNOWN = 0x7F
UNKNOWN_FEATURES = ("This EROFS volume uses features Strata does not know "
                    "(0x%X), so it is not read.")

PLAIN, PACKED_FULL, INLINE, PACKED_COMPACT, CHUNKS = range(5)
LAYOUTS = ("in whole blocks", "compressed", "in blocks, the end in the inode",
           "compressed", "in chunks")
# A piece of a compressed file: not compressed, or by one of two methods.
STORED, HEAD1, INSIDE, HEAD2 = range(4)
# What the map of a compressed file says of itself.
SHORT_INDEX, BIG1, BIG2, END_INLINE, TURNED, END_ELSEWHERE = (
    1, 2, 4, 8, 0x10, 0x20)
COUNT = 1 << 11                         # the number is of packed blocks
METHODS = ("LZ4", "MicroLZMA", "DEFLATE", "Zstandard")
MAX_PIECE = 12 << 20                    # the longest there can be, unpacked
MAX_PACKED = 1 << 20
MAX_INDEX = 1 << 27
CACHE = 32 << 20

XATTR_VALUE_CAP = 4096
SPACES = {1: "user.", 2: "system.posix_acl_access",
          3: "system.posix_acl_default", 4: "trusted.", 5: "lustre.",
          6: "security."}
TYPES = {1: "file", 2: "dir", 3: "chardev", 4: "blockdev", 5: "fifo",
         6: "socket", 7: "symlink"}
OF_MODE = {0x8000: "file", 0x4000: "dir", 0x2000: "chardev",
           0x6000: "blockdev", 0x1000: "fifo", 0xC000: "socket",
           0xA000: "symlink"}
EPOCH = datetime.datetime(1970, 1, 1)
NO_CONTENT = ("The compressed content of this file cannot be unpacked at byte "
              "%d (%s).")
OTHER_DEVICE = ("Part of this file is on another device (%d), which this "
                "volume names and is not here.")

Extent = collections.namedtuple(
    "Extent", "at length kind place size")     # kind: see _unpack


def _iso(sec, nsec=0):
    try:
        return (EPOCH + datetime.timedelta(
            seconds=sec, microseconds=nsec // 1000
            if 0 <= nsec < 10 ** 9 else 0)).isoformat() + "Z"
    except OverflowError:
        return None


class Super(object):

    def __init__(self, raw):
        if raw[:4] != MAGIC or len(raw) < 128:
            raise ValueError("No EROFS superblock.")
        (self.checksum, self.compat, self.bits, slots, self.root, self.inodes,
         self.built, self.built_nsec, self.blocks, self.meta, self.xattrs) = \
            struct.unpack_from("<IIBBHQQIIII", raw, 4)
        self.uuid = raw[48:64]
        self.label = raw[64:80].split(b"\0")[0].decode("utf-8", "replace")
        (self.incompat, self.methods, self.devices, self.device_slots,
         folder_bits, self.prefixes, self.prefix_at, self.packed) = \
            struct.unpack_from("<IHHHBBIQ", raw, 80)
        self.config_at = SUPER + 128 + 16 * slots
        if not 9 <= self.bits <= 16 or folder_bits or not self.blocks:
            raise ValueError("The EROFS superblock makes no sense.")
        self.block = 1 << self.bits

    @property
    def size(self):
        return self.blocks << self.bits


def find(source, offset=0):
    try:
        return Super(source.read_at(offset + SUPER, 128))
    except ValueError:
        return None


def detect(source, offset=0):
    return "EROFS" if find(source, offset) else None


class Inode(object):
    def __init__(self, fs, nid, raw, offset):
        self.num, self.offset = nid, offset
        form, count, self.mode = struct.unpack_from("<HHH", raw)
        self.layout = form >> 1 & 7
        self.wide = form & 1
        if self.wide:
            (self.size, self.data, self.ino, self.uid, self.gid, sec, nsec,
             self.links) = struct.unpack_from("<QIIIIqII", raw, 8)
        else:
            (self.links, self.size, _, self.data, self.ino, self.uid,
             self.gid) = struct.unpack_from("<HIIIIHH", raw, 6)
            sec, nsec = fs.sb.built, fs.sb.built_nsec
        self.mtime = _iso(sec, nsec)
        self.xattr_size = 12 + (count - 1) * 4 if count else 0
        self.end = offset + (64 if self.wide else 32) + self.xattr_size
        self.map = None

    @property
    def kind(self):
        return OF_MODE.get(self.mode & 0xF000, "")

    @property
    def is_dir(self):
        return self.mode & 0xF000 == 0x4000

    @property
    def packed(self):
        return self.layout in (PACKED_FULL, PACKED_COMPACT) and self.size > 0


class ErofsFS(object):

    name = "EROFS"

    def __init__(self, source):
        self.source = source
        self.sb = sb = Super(source.read_at(SUPER, 128))
        if sb.incompat & ~KNOWN:
            raise ValueError(UNKNOWN_FEATURES % (sb.incompat & ~KNOWN))
        self.root_node = sb.root
        self.block_size, self.label = sb.block, sb.label
        self.damage, self._inodes, self._told = Damage(), {}, set()
        self._pieces, self._held = collections.OrderedDict(), 0
        self.dictionary = 0
        if sb.compat & C_CHECKSUM:
            size = sb.block - SUPER if sb.block > SUPER else sb.block
            raw = source.read_at(SUPER, size)
            got = crc32c(raw[:4] + bytes(4) + raw[8:]) ^ 0xFFFFFFFF
            if got != sb.checksum:
                self.damage.add("The checksum of the EROFS superblock does "
                                "not match it. Some of what it says can be "
                                "wrong.")
        self._configs()
        self._long = self._prefixes()

    def _configs(self):
        """What the superblock says of how each method was used. Only one
        number of LZMA's is needed."""
        sb, at = self.sb, self.sb.config_at
        if not sb.incompat & CONFIGS:
            return
        for n in range(16):
            if sb.methods >> n & 1:
                at = at + 3 & ~3
                raw = self.source.read_at(at, 16)
                if len(raw) < 16:
                    break
                if n == 1:
                    self.dictionary, = struct.unpack_from("<I", raw, 2)
                at += 2 + (struct.unpack_from("<H", raw)[0] or 65536)

    def _prefixes(self):
        """[(first part, the rest)] of long names of attributes."""
        sb, out = self.sb, []
        if not sb.incompat & PREFIXES or not sb.prefixes:
            return out
        at, packed = sb.prefix_at * 4, None
        if sb.incompat & FRAGMENTS and sb.packed:
            packed = self.inode(sb.packed)
        try:
            for _ in range(sb.prefixes):
                read = (lambda a, n: self._read(packed, a, n)) if packed \
                    else self.source.read_at
                size, = struct.unpack("<H", read(at, 2))
                raw = read(at + 2, size)
                out.append(SPACES.get(raw[0], "%d." % raw[0])
                           + raw[1:].decode("utf-8", "replace"))
                at = at + 2 + size + 3 & ~3
        except (ValueError, IndexError, struct.error):
            self.damage.add("The list of long attribute names is damaged.")
        return out

    # --- inodes -----------------------------------------------------------------

    def inode(self, nid):
        if nid not in self._inodes:
            at, got = (self.sb.meta << self.sb.bits) + nid * 32, None
            raw = self.source.read_at(at, 64) if at < self.sb.size else b""
            if len(raw) == 64 or len(raw) >= 32 and not raw[0] & 1:
                got = Inode(self, nid, raw, at)
                if not got.kind or got.layout > CHUNKS or \
                        got.size >= 1 << 60:
                    got = None
            if len(self._inodes) > 200000:
                self._inodes.clear()
            self._inodes[nid] = got
        return self._inodes[nid]

    def _note(self, text, ino, where=""):
        self.damage.add(text, "inode %d%s" % (ino.num, where),
                        "erofs:%d" % ino.num)

    # --- where content is -------------------------------------------------------

    def _plain(self, ino):
        """[(at, length, offset or None for a hole or -1 for not known, used)]
        of a file that is not compressed."""
        sb, size = self.sb, ino.size
        if not size:
            return []
        if ino.layout in (PLAIN, INLINE):
            blocks = -(-size // sb.block) - (ino.layout == INLINE)
            out, whole = [], blocks << sb.bits
            if whole > 0:
                start = ino.data << sb.bits
                if ino.data == 0 or start + whole > sb.size:
                    self._note(OUTSIDE, ino)
                    start = -1
                out.append((0, whole, start, min(whole, size)))
            if size > max(whole, 0):
                out.append((whole, size - whole, ino.end, size - whole))
            return out
        # In chunks.
        form = ino.data & 0xFFFF
        bits = sb.bits + (form & 31)
        wide = form & 0x20
        each = 8 if wide else 4
        at, count = -(-ino.end // each) * each, -(-size >> bits)
        if form & ~0x3F or bits > 60 or count * each > MAX_INDEX:
            self._note(BAD_MAP, ino)
            return [(0, size, -1, size)]
        raw = self.source.read_at(at, count * each)
        out = []
        for n in range(count):
            begin = n << bits
            length = min(1 << bits, -(-(size - begin) // sb.block) * sb.block)
            place, device = -1, 0
            if (n + 1) * each <= len(raw):
                if wide:
                    _, device, place = struct.unpack_from("<HHI", raw, n * 8)
                else:
                    place, = struct.unpack_from("<I", raw, n * 4)
                if place == 0xFFFFFFFF:
                    place = None
                elif device:
                    place = -1 - device
                elif (place << sb.bits) + length > sb.size or not place:
                    self._note(OUTSIDE, ino)
                    place = -1
                else:
                    place <<= sb.bits
            else:
                self._note(BAD_MAP, ino)
            used = min(length, size - begin)
            if out:
                a, n0, p0, u0 = out[-1]
                if p0 == place and (place is None or place < 0) or \
                        None not in (place, p0) and p0 >= 0 and \
                        p0 + n0 == place:
                    out[-1] = a, n0 + length, p0, u0 + used
                    continue
            out.append((begin, length, place, used))
        return out

    def _index(self, ino, start, bits, count, short, big):
        """For each part of 4 KB or so of a compressed file: (kind, place in
        it, block or how many packed blocks there are), and where the index
        ends. Stops early at what is damaged."""
        read = self.source.read_at
        if not short:
            raw = read(start + 8, count * 8)
            for at in range(0, len(raw) & ~7, 8):
                kind, place, block = struct.unpack_from("<HHI", raw, at)
                kind &= 3
                if kind == INSIDE:
                    block &= 0xFFFF
                    yield kind, 0, block & COUNT - 1 if block & COUNT else 0
                else:
                    yield kind, place, block
            return
        # In packs: of 2 parts in 8 bytes, or of 16 in 32 bytes.
        low = max(bits, 12)
        mask = (1 << low) - 1
        for at, parts in self._packs(start, count, big[1]):
            raw = read(at, 32 if parts == 16 else 8)
            if len(raw) < (32 if parts == 16 else 8):
                return
            each = 14 if parts == 16 else 16
            whole = int.from_bytes(raw[:-4], "little")
            block, = struct.unpack_from("<I", raw, len(raw) - 4)
            pending = 0
            if not big[0]:
                block += 1
            for n in range(min(parts, count)):
                v = whole >> n * each
                kind, value = v >> low & 3, v & mask
                if kind == INSIDE:
                    blocks = value & COUNT - 1 if value & COUNT else 0
                    block += blocks or pending
                    pending = 0
                    yield kind, 0, blocks
                else:
                    block += pending
                    yield kind, value, block
                    pending = 1
            count -= parts
            if count <= 0:
                return

    @staticmethod
    def _packs(start, count, dense):
        """(place, parts in it) of each pack of a short index."""
        first = (32 - start % 32) // 4 & 7
        middle = (count - first) // 16 * 16 if dense and first < count else 0
        at = start
        n = 0
        while n < count:
            if first <= n < first + middle:
                yield at, 16
                at, n = at + 32, n + 16
            else:
                yield at, 2
                at, n = at + 8, n + 2

    def _extents(self, ino):
        """[Extent] of a compressed file, end to end. `kind` is a method's
        number, "stored", "turned", "elsewhere" (in the hidden file) or
        "unknown"."""
        if ino.map is not None:
            return ino.map
        sb = self.sb
        head = -(-ino.end // 8) * 8
        raw = self.source.read_at(head, 8)
        if len(raw) < 8:
            self._note(BAD_MAP, ino)
            ino.map = [Extent(0, ino.size, "unknown", 0, 0)]
            return ino.map
        first, advise, methods, shift = struct.unpack("<IHBB", raw)
        if shift & 0x80:                # all of it is in the hidden file
            ino.map = [Extent(0, ino.size, "elsewhere", struct.unpack(
                "<Q", raw)[0] ^ 1 << 63, ino.size)]
            return ino.map
        bits = sb.bits + (shift & 7)
        count = -(-ino.size >> bits)
        start = head + 8
        short = ino.layout == PACKED_COMPACT
        if short and bits > 14 or count > MAX_INDEX >> 2:
            self._note(BAD_MAP, ino)
            ino.map = [Extent(0, ino.size, "unknown", 0, 0)]
            return ino.map
        dense = bool(advise & SHORT_INDEX) and bits <= 12
        out, n, last = [], 0, None

        def close(end):
            """Adds the piece that began at `last` and goes on to `end`."""
            begin, kind, block, blocks = last
            method = ("turned" if advise & TURNED else "stored") \
                if kind == STORED else \
                methods & 15 if kind == HEAD1 else methods >> 4
            place, size = block << sb.bits, max(1, blocks) << sb.bits
            if end <= begin or end - begin > MAX_PIECE or \
                    size > MAX_PACKED or not block or \
                    place + size > sb.size:
                self._note(BAD_MAP, ino)
                method = "unknown"
            out.append(Extent(begin, end - begin, method, place, size))
        for kind, place, block in self._index(
                ino, start, bits, count, short,
                (bool(advise & BIG1), dense)):
            if kind == INSIDE:
                if last is None:
                    break
                if block:
                    last[3] = block
            else:
                if place >= 1 << bits or last is None and (n or place):
                    break
                n += 1
                if (n - 1 << bits) + place >= ino.size and last:
                    continue            # only marks the end
                if last:
                    close((n - 1 << bits) + place)
                last = [(n - 1 << bits) + place, kind, block, 0]
                continue
            n += 1
        if last is None or n < count or last[0] >= ino.size:
            self._note(BAD_MAP, ino)
            known = last[0] if last else 0
            ino.map = [x for x in out if x.at < known]
            if known < ino.size:
                ino.map.append(Extent(known, ino.size - known, "unknown",
                                      0, 0))
            return ino.map
        begin, length = last[0], ino.size - last[0]
        if advise & END_ELSEWHERE:
            if not short:
                first |= last[2] << 32
            out.append(Extent(begin, length, "elsewhere", first, length))
        elif advise & END_INLINE and first >> 16:
            # Right after the index.
            at = start + 8 + count * 8
            if short:
                for at, parts in self._packs(start, count, dense):
                    pass
                at += 32 if parts == 16 else 8
            last[2] = 1                 # it is in no block of its own
            close(ino.size)
            out[-1] = out[-1]._replace(place=at, size=first >> 16)
        else:
            close(ino.size)
        ino.map = out
        return out

    # --- content ----------------------------------------------------------------

    def _unpack(self, ino, x):
        """The content of one piece."""
        key = ino.num, x.at
        if key in self._pieces:
            self._pieces.move_to_end(key)
            return self._pieces[key]
        if x.kind == "unknown":
            raise ValueError(NO_CONTENT % (x.at, "what says where it is is "
                                           "damaged"))
        raw = self.source.read_at(x.place, x.size)
        if len(raw) < x.size:
            raise ValueError(NO_CONTENT % (x.at, "it is outside the volume"))
        try:
            out = self._decode(x, raw)
        except (ValueError, zlib.error, lzma.LZMAError, IndexError) as exc:
            raise ValueError(NO_CONTENT % (x.at, exc))
        if len(out) < x.length:
            raise ValueError(NO_CONTENT % (x.at, "it is too short"))
        out = bytes(out[:x.length])
        self._pieces[key] = out
        self._held += len(out)
        while self._held > CACHE and len(self._pieces) > 1:
            self._held -= len(self._pieces.popitem(last=False)[1])
        return out

    def _decode(self, x, raw):
        want = x.length
        if x.kind == "stored":
            return raw[:want]
        if x.kind == "turned":
            # Each byte is where it would be in a block of the file, and what
            # goes past the end of the block is at its start.
            skip = x.at & self.sb.block - 1
            part = raw[skip:self.sb.block][:want]
            return part + raw[:want - len(part)]
        if self.sb.incompat & PADDED:
            raw = raw.lstrip(b"\0")
        if x.kind == 0:
            try:
                out = lz4_block_decompress(raw, MAX_PIECE)
                if len(out) >= want:
                    return out
            except CorruptStream:
                pass
            return _lz4_start(raw, want)
        if x.kind == 1:
            if not raw:
                raise ValueError("it is empty")
            props = raw[0] ^ 0xFF
            if props >= 225:
                raise ValueError("its settings make no sense")
            unpack = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
                "id": lzma.FILTER_LZMA1, "lc": props % 9,
                "lp": props // 9 % 5, "pb": props // 45,
                "dict_size": min(max(self.dictionary, 4096), 8 << 20)}])
            return unpack.decompress(b"\0" + raw[1:] + bytes(16), want)
        if x.kind == 2:
            return zlib.decompressobj(-15).decompress(raw, want)
        if x.kind == 3:
            return zstd_decompress(raw, MAX_PIECE)
        raise ValueError("it is packed in a way Strata does not know, %d"
                         % x.kind)

    def _read(self, ino, off, length, depth=0):
        length = min(length, ino.size - off)
        if off < 0 or length <= 0:
            return b""
        out = bytearray()
        if not ino.packed:
            for at, size, place, _ in self._plain(ino):
                if at + size <= off or at >= off + length:
                    continue
                skip = max(0, off - at)
                take = min(size - skip, off + length - at - skip)
                if place is None:
                    out += bytes(take)
                elif place < -1:
                    raise ValueError(OTHER_DEVICE % (-1 - place))
                elif place < 0:
                    raise ValueError(NO_CONTENT.replace(
                        "compressed content of this file cannot be unpacked",
                        "content of this file cannot be read") % (
                            at, "what says where it is is damaged"))
                else:
                    out += self.source.read_at(place + skip, take)
            return bytes(out)
        pieces = self._extents(ino)
        n = _which(pieces, off)
        while n < len(pieces) and pieces[n].at < off + length:
            x = pieces[n]
            skip = max(0, off - x.at)
            take = min(x.length - skip, off + length - x.at - skip)
            if x.kind == "elsewhere":
                hidden = self.inode(self.sb.packed) if self.sb.packed and \
                    not depth else None
                got = self._read(hidden, x.place + skip, take, 1) \
                    if hidden else b""
                if len(got) < take:
                    raise ValueError(NO_CONTENT % (
                        x.at, "the file that holds it is damaged"))
                out += got
            else:
                out += self._unpack(ino, x)[skip:skip + take]
            n += 1
        return bytes(out)

    def runs(self, ino):
        """Where the content is, holes included, end to end. A compressed
        file's are the places of its packed pieces."""
        if ino.kind not in ("file", "dir", "symlink"):
            return []
        out, bits = [], self.sb.bits

        def run(at, place, length, used):
            r = {"offset": place if place is not None and place >= 0 else 0,
                 "length": length,
                 "block": place >> bits if place is not None and place >= 0
                 else 0,
                 "blocks": -(-length >> bits), "logical": at >> bits,
                 "sparse": place is None or place < 0, "initialised": True,
                 "used": used}
            if place is not None and place < 0:
                r["unknown"] = True
            out.append(r)
            return r
        if not ino.packed:
            for at, length, place, used in self._plain(ino):
                run(at, place, length, used)
            return out
        for x in self._extents(ino):
            if x.kind == "unknown":
                run(x.at, -1, x.length, x.length)
            elif x.kind != "elsewhere":
                r = run(x.at, x.place, x.size, x.length)
                r["unpacked"] = x.length
                r["compression"] = x.kind if isinstance(x.kind, str) else \
                    METHODS[x.kind] if x.kind < len(METHODS) else str(x.kind)
        return out

    def _for(self, entry, stream):
        if stream:
            raise UnsupportedStream(self.name, stream)
        return self.inode(entry["inode"])

    def read_file(self, entry, max_bytes=None, stream=""):
        ino = self._for(entry, stream)
        if ino is None:
            return no_record(entry)
        return self.read_range(entry, 0, ino.size if max_bytes is None
                               else min(ino.size, max_bytes))

    def read_range(self, entry, off, length, stream=""):
        ino = self._for(entry, stream)
        if ino is None:
            return no_record(entry)
        if ino.kind not in ("file", "symlink"):
            return b""
        return self._read(ino, off, length)

    # --- folders ----------------------------------------------------------------

    def names_in(self, ino):
        """[(name, inode, type)] of a folder."""
        out, block = [], self.sb.block
        for at in range(0, ino.size, block):
            try:
                raw = self._read(ino, at, block)
            except ValueError:
                raw = b""
            first = struct.unpack_from("<H", raw, 8)[0] \
                if len(raw) >= 12 else 0
            if first < 12 or first % 12 or first > len(raw):
                self._note(BAD_FOLDER, ino, ", at byte %d of it" % at)
                if not raw:
                    break
                continue
            rows = [struct.unpack_from("<QHB", raw, i)
                    for i in range(0, first, 12)]
            ends = [row[1] for row in rows[1:]] + [len(raw)]
            for (nid, start, kind), end in zip(rows, ends):
                name = raw[start:end]
                if end == len(raw):
                    name = name.split(b"\0")[0]
                if not first <= start < end <= len(raw) or not name or \
                        b"/" in name or b"\0" in name:
                    self._note(BAD_FOLDER, ino, ", at byte %d of it" % at)
                    continue
                if name not in (b".", b".."):
                    out.append((name, nid, kind))
        return out

    def listdir(self, node=None, path="/"):
        ino = self.inode(self.sb.root if node is None else node)
        if ino is None or not ino.is_dir:
            if node in (None, self.sb.root):
                self.damage.add(BAD_INODE, "the top folder")
            return []
        out = []
        for name, nid, kind in self.names_in(ino):
            child = self.inode(nid)
            if child is None and nid not in self._told:
                self._told.add(nid)
                self.damage.add(BAD_INODE, "inode %d" % nid,
                                "erofs:%d" % nid)
            out.append(self._entry(name, nid, kind, child, path))
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        return out

    def _entry(self, name, nid, kind, child, path):
        name = name.decode("utf-8", "replace")
        kind = child.kind if child else TYPES.get(kind, "")
        return {
            "name": name, "path": path.rstrip("/") + "/" + name,
            "inode": nid, "number": nid, "is_dir": kind == "dir",
            "deleted": False, "type": kind,
            "size": child.size if child and kind in ("file", "symlink")
            else 0,
            "mode": statmod.filemode(child.mode) if child else None,
            "uid": child.uid if child else None,
            "gid": child.gid if child else None,
            "links": child.links if child else None,
            "created": None, "modified": child.mtime if child else None,
            "accessed": None, "changed": None, "system": False,
            "id": "erofs:%d" % nid,
        }

    # --- attributes -------------------------------------------------------------

    def xattrs(self, ino, cap=XATTR_VALUE_CAP):
        """[(name, value up to `cap` bytes, whole size)]"""
        if not ino.xattr_size:
            return []
        end = ino.end
        at = end - ino.xattr_size
        raw = self.source.read_at(at, ino.xattr_size)
        out, bad = [], len(raw) < ino.xattr_size
        if not bad:
            shared = raw[4]
            pos = 12 + 4 * shared
            for n in struct.unpack_from("<%dI" % shared, raw, 12) \
                    if pos <= len(raw) else ():
                got = self._attribute((self.sb.xattrs << self.sb.bits)
                                      + 4 * n, cap)
                if got:
                    out.append(got[:3])
                bad = bad or not got
            while pos + 4 <= len(raw) and any(raw[pos:pos + 4]):
                got = self._attribute(at + pos, cap)
                if not got or at + pos + got[3] > end:
                    bad = True
                    break
                out.append(got[:3])
                pos += got[3]
        if bad:
            self._note(BAD_XATTR, ino)
        return out

    def _attribute(self, at, cap):
        head = self.source.read_at(at, 4)
        if len(head) < 4 or at >= self.sb.size:
            return None
        n, space, size = struct.unpack("<BBH", head)
        raw = self.source.read_at(at + 4, n + min(size, cap))
        if len(raw) < n + min(size, cap):
            return None
        if space & 0x80:
            if space & 0x7F >= len(self._long):
                return None
            front = self._long[space & 0x7F]
        else:
            front = SPACES.get(space)
        if front is None:
            return None
        return (front + raw[:n].decode("utf-8", "replace"), raw[n:], size,
                4 + n + size + 3 & ~3)

    # --- details ----------------------------------------------------------------

    def stat(self, entry):
        info = {"filesystem": self.name, "cluster_size": self.sb.block,
                "inode": entry["inode"]}
        ino = self.inode(entry["inode"])
        if ino is None:
            info["recovery"] = ("The folder has this name, and inode %d is "
                                "empty or damaged." % entry["inode"])
            return info
        info.update(inode_offset=ino.offset, mode=statmod.filemode(ino.mode),
                    links=ino.links, uid=ino.uid, gid=ino.gid,
                    mapping=LAYOUTS[ino.layout])
        if not ino.wide:
            info["note"] = ("This file has no time of its own. The time shown "
                            "is when the volume was made.")
        attrs = self.xattrs(ino)
        if attrs:
            info["xattrs"] = [
                {"name": n, "size": size, "truncated": size > len(v),
                 "value": base64.b64encode(v).decode("ascii")}
                for n, v, size in attrs]
        runs = self.runs(ino)
        if runs:
            info["runs"] = runs
        if ino.packed and ino.kind == "file":
            pieces = self._extents(ino)
            how = sorted({METHODS[x.kind] if x.kind < len(METHODS)
                          else "method %d" % x.kind for x in pieces
                          if isinstance(x.kind, int)})
            info["compression"] = {
                "codec": ", ".join(how) or "none",
                "findings": ["%d bytes of this file's end are kept in the "
                             "volume's hidden file for such ends."
                             % x.length for x in pieces
                             if x.kind == "elsewhere"]}
        elif not ino.packed and runs and ino.kind == "file" and \
                not runs[-1]["sparse"]:
            last = runs[-1]
            spare = last["length"] - last["used"]
            if spare > 0:
                info["slack"] = {"offset": last["offset"] + last["used"],
                                 "length": spare}
        return info

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        sb = self.sb
        return {
            "type": self.name, "label": sb.label, "uuid": sb.uuid.hex(),
            "block_size": sb.block, "cluster_size": sb.block,
            "blocks": sb.blocks, "inodes": sb.inodes,
            "created": _iso(sb.built, sb.built_nsec),
            "features": [name for bit, name in (
                (CONFIGS, "compression"), (CHUNKED, "files in chunks"),
                (DEVICES, "more devices"), (INLINE_ENDS, "packed ends inline"),
                (FRAGMENTS, "ends packed together"),
                (PREFIXES, "long attribute names")) if sb.incompat & bit],
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        out, seen, stack = [], {self.sb.root}, [self.sb.root]
        if self.sb.packed and self.sb.incompat & FRAGMENTS:
            seen.add(self.sb.packed)
            stack.append(self.sb.packed)
        while stack:
            ino = self.inode(stack.pop())
            if ino is None:
                continue
            if ino.is_dir:
                for _name, nid, _kind in self.names_in(ino):
                    if nid not in seen:
                        seen.add(nid)
                        stack.append(nid)
            elif ino.kind == "file":
                out += [(r["offset"], r["offset"] + r["length"])
                        for r in self.runs(ino) if not r["sparse"]]
        return out


def _which(pieces, off):
    low, high = 0, len(pieces)
    while high - low > 1:
        mid = (low + high) // 2
        if pieces[mid].at <= off:
            low = mid
        else:
            high = mid
    return low


def _lz4_start(raw, want):
    """The first `want` bytes of an LZ4 block that something else follows."""
    out, at = bytearray(), 0
    while len(out) < want:
        token = raw[at]
        at += 1
        n = token >> 4
        if n == 15:
            while True:
                n += raw[at]
                at += 1
                if raw[at - 1] != 255:
                    break
        out += raw[at:at + n]
        at += n
        if len(out) >= want or at >= len(raw):
            break
        back = raw[at] | raw[at + 1] << 8
        at += 2
        n = token & 15
        if n == 15:
            while True:
                n += raw[at]
                at += 1
                if raw[at - 1] != 255:
                    break
        n = min(n + 4, want - len(out))
        if not 0 < back <= len(out):
            raise ValueError("it refers to what is not there")
        for _ in range(-(-n // back)):
            out += out[-back:]
        # Copied in whole steps, so there can be too much.
        extra = -(-n // back) * back - n
        if extra:
            del out[-extra:]
    return out
