"""Build a small synthetic Btrfs image in memory, from the layout in the
kernel's btrfs_tree.h: one device, 4 KB sectors and tree blocks, metadata
kept twice. Addresses in the volume are not places on the device, as on any
real one.

    /plain.bin      two extents with a hole between, and attributes
    /inline.txt     kept in the tree
    /set-aside.bin  one extent never written
    /zlib.bin /lzo.bin /zstd.bin   compressed
    /zlib-inline.txt               compressed, and kept in the tree
    /link           symbolic link
    /new-name.txt   was old-name.txt in an older tree block
    /volume/        a subvolume: in.txt, and nested/, one inside it
    /snapshot/      a snapshot of it, where nested/ is only a name
    deleted, and left in older tree blocks:
    /gone.bin /reused.bin /gone-folder/inner.txt, and /old-volume/old.txt, a
    subvolume
"""

import hashlib
import struct
import zlib

from engine.fs.xxhash import xxh64
from engine.vhdx import crc32c

BLOCK = 4096
FSID = bytes(range(16))
MTIME = 1700000000
SIZE = 0x130000
# logical address, length, type, places on the device
SYSTEM = (0x1000000, 0x8000, 2, [0x20000])
META = (0x1100000, 0x40000, 4 | 0x20, [0x30000, 0x70000])
DATA = (0x2000000, 0x80000, 1, [0xB0000])
LAST = (1 << 64) - 1
GEN = 20


def text(tag, n):
    return ("".join("%s %05d\n" % (tag, i) for i in range(n // 8 + 1))
            .encode()[:n])


def lzo_literals(data):
    """An LZO block of nothing but literals (4 to 238 bytes)."""
    return bytes([17 + len(data)]) + data + b"\x11\0\0"


def lzo_file(data):
    """The way Btrfs packs a file with LZO: a piece for each sector, here
    with all but the first 200 bytes made by copying those."""
    out = b""
    for at in range(0, len(data), BLOCK):
        want = data[at:at + BLOCK]
        assert want == (want[:200] * 21)[:len(want)]
        piece = bytes([217]) + want[:200]
        left = len(want) - 200          # one copy, from 200 bytes back
        extra = left - 2 - 31
        piece += b"\x20" + bytes((extra - 1) // 255) + bytes(
            [(extra - 1) % 255 + 1]) + struct.pack("<H", 199 << 2)
        piece += b"\x11\0\0"
        here = 4 + len(out)
        if BLOCK - here % BLOCK < 4:
            out += bytes(BLOCK - here % BLOCK)
        out += struct.pack("<I", len(piece)) + piece
    return struct.pack("<I", 4 + len(out)) + out


def zstd_raw(data):
    """A Zstandard frame with its content as it is."""
    return struct.pack("<IBI", 0xFD2FB528, 0xA0, len(data)) + (
        len(data) << 3 | 1).to_bytes(3, "little") + data


CONTENT = {
    "plain": text("pl", 6000) + bytes(8192 - 6000 + 8192) + text("en", 3000),
    "inline": text("in", 500), "aside": text("as", 4096) + bytes(5000),
    "zlib": text("zl", 20000), "zstd": text("zs", 9000),
    "lzo": text("lz", 200) * 40, "in": text("iv", 5000),
    "zinline": text("zi", 900), "gone": text("go", 7000),
    "reused": text("re", 4096), "inner": text("nr", 100),
    "old": text("ol", 300), "new": text("nw", 60)}


def inode(size, mode, gen, links=1, when=MTIME):
    return struct.pack("<QQQQQIIIIQQQ32x", gen, gen, size, size, 0, links,
                       70000, 1000, mode, 0, 0, 0) + b"".join(
        struct.pack("<QI", when, 123456789) for _ in range(4))


def named(num, kind, name, ftype, value=b""):
    return struct.pack("<QBQQHHB", num, kind, LAST if kind == 132 else 0, 1,
                       len(value), len(name), ftype) + name + value


def extent(disk, disk_length, skip, length, whole=None, packed=0, kind=1,
           gen=10):
    return struct.pack("<QQBBHBQQQQ", gen, whole or length, packed, 0, 0, kind,
                       disk, disk_length, skip, length)


def inline(data, whole=None, packed=0):
    return struct.pack("<QQBBHB", 10, whole or len(data), packed, 0, 0,
                       0) + data


class Tree(object):
    """The items of a tree of files."""

    def __init__(self, gen):
        self.gen, self.items, self.index = gen, {}, 2

    def folder(self, num, links=1):
        self.items[num, 1, 0] = inode(0, 0o40755, self.gen, links)

    def name(self, parent, name, num, ftype=1, kind=1):
        self.index += 1
        self.items[parent, 96, self.index] = named(num, kind, name, ftype)
        self.items[parent, 84, crc32c(name)] = named(num, kind, name, ftype)
        if kind == 1:
            self.items[num, 12, parent] = struct.pack(
                "<QH", self.index, len(name)) + name

    def file(self, parent, name, num, size, extents, mode=0o100644, ftype=1):
        self.items[num, 1, 0] = inode(size, mode, self.gen)
        self.name(parent, name, num, ftype)
        for at, x in extents:
            self.items[num, 108, at] = x


class Image(object):
    def __init__(self, csum=0):
        self.data = bytearray(SIZE)
        self.csum = csum
        self.chunks = [SYSTEM, META, DATA]
        self.next_meta, self.next_data = META[0], DATA[0]
        self.extents, self.sums = {}, {}
        self.roots = {}

    def put(self, logical, raw):
        for start, size, _, places in self.chunks:
            if start <= logical < start + size:
                for p in places:
                    at = p + logical - start
                    self.data[at:at + len(raw)] = raw

    def store(self, content, gen=10):
        """An extent of data: (address, length on disk)"""
        at, size = self.next_data, -(-len(content) // BLOCK) * BLOCK
        self.put(at, content)
        self.next_data += size
        self.extents[at, 168, size] = struct.pack("<QQQ", 1, gen, 1)
        content = content.ljust(size, b"\0")
        self.sums[at] = b"".join(self.summed(content[i:i + BLOCK])
                                 for i in range(0, size, BLOCK))
        return at, size

    def sum(self, raw):
        raw[:32] = self.summed(bytes(raw[32:])).ljust(32, b"\0")
        return bytes(raw)

    def summed(self, body):
        """`csum` 9 is a kind there is not, so nothing is checked."""
        return b"" if self.csum == 9 else \
            struct.pack("<I", crc32c(body)) if self.csum == 0 else \
            struct.pack("<Q", xxh64(body)) if self.csum == 1 else \
            hashlib.sha256(body).digest() if self.csum == 2 else \
            hashlib.blake2b(body, digest_size=32).digest()

    def block(self, at, level, gen, owner, rows):
        raw = bytearray(BLOCK)
        raw[32:48] = FSID
        struct.pack_into("<QQ", raw, 48, at, 1)
        struct.pack_into("<QQIB", raw, 80, gen, owner, len(rows), level)
        end = BLOCK - 101
        for i, (key, value) in enumerate(rows):
            if level:
                struct.pack_into("<QBQQQ", raw, 101 + i * 33, *(key + value))
            else:
                end -= len(value)
                struct.pack_into("<QBQII", raw, 101 + i * 25,
                                 *(key + (end, len(value))))
                raw[101 + end:101 + end + len(value)] = value
        assert level or 25 * len(rows) <= end
        self.put(at, self.sum(raw))

    def tree(self, owner, items, gen=GEN, start=None):
        """Writes a tree. Returns the address, generation and level."""
        at = start or self.next_meta
        rows, leaves, used = [], [], 0
        for key in sorted(items):
            size = 25 + len(items[key])
            if used + size > BLOCK - 101:
                leaves.append(rows)
                rows, used = [], 0
            rows.append((key, items[key]))
            used += size
        leaves.append(rows)
        top = []
        for rows in leaves:
            self.block(at, 0, gen, owner, rows)
            top.append((rows[0][0], (at, gen)))
            at += BLOCK
        if len(leaves) > 1:
            self.block(at, 1, gen, owner, top)
            at += BLOCK
        if start is None:
            self.next_meta = at
        return at - BLOCK, gen, int(len(leaves) > 1)

    def subvolume(self, owner, tree):
        at, gen, level = self.tree(owner, tree.items, tree.gen)
        self.roots[owner, 132, 0] = (
            inode(0, 0o40755, gen) + struct.pack(
                "<QQQQQQQI", gen, 256, at, 0, BLOCK, 0, 0, 1)
            + bytes(17) + bytes([0, level]) + bytes(200))

    def finish(self, devices=1, log=0):
        self.subvolume_like(2, self.extents)
        self.subvolume_like(7, {
            ((1 << 64) - 10, 128, at): sums for at, sums in self.sums.items()
            if any(a == at for a, _, _ in self.extents)})
        roots = self.tree(1, self.roots)
        chunks = {}
        for start, size, kind, places in self.chunks:
            chunks[256, 228, start] = struct.pack(
                "<QQQQIIIHH", size, 2, 65536, kind, BLOCK, BLOCK, BLOCK,
                len(self.stripes(places)), 1) + b"".join(
                struct.pack("<QQ16x", *s) for s in self.stripes(places))
        top = self.tree(3, chunks, start=SYSTEM[0])
        first = struct.pack("<QBQ", 256, 228, SYSTEM[0]) + \
            chunks[256, 228, SYSTEM[0]]
        sb = bytearray(BLOCK)
        sb[32:48] = FSID
        struct.pack_into("<QQ8sQQQQQ", sb, 48, 0x10000, 1, b"_BHRfS_M", GEN,
                         roots[0], top[0], log, 0)
        struct.pack_into("<QQQQIIIII", sb, 112, SIZE, 0x50000, 6, devices,
                         BLOCK, BLOCK, BLOCK, BLOCK, len(first))
        struct.pack_into("<QHBB", sb, 188, 0x258, self.csum, roots[2], top[2])
        struct.pack_into("<Q", sb, 201, 1)
        sb[299:311] = b"strata-btrfs"
        sb[811:811 + len(first)] = first
        self.data[0x10000:0x11000] = self.sum(sb)
        return bytes(self.data)

    @staticmethod
    def stripes(places):
        return [(1, p) for p in places]

    def subvolume_like(self, owner, items):
        at, gen, level = self.tree(owner, items)
        self.roots[owner, 132, 0] = (
            bytes(160) + struct.pack("<QQQQQQQI", gen, 0, at, 0, BLOCK, 0, 0,
                                     1) + bytes(17) + bytes([0, level])
            + bytes(200))


def double(raw):
    """Each byte times 2 in the field RAID 6 uses."""
    return bytes(b << 1 & 0xFF ^ (0x1D if b & 0x80 else 0) for b in raw)


class Spread(Image):
    """The same volume over several devices, its data and tree blocks spread
    as the profile `kind` says (a bit of the chunk's type)."""

    def __init__(self, csum, count, kind):
        super().__init__(csum)
        self.count, self.kind = count, kind
        self.chunks = [(SYSTEM[0], SYSTEM[1], 2 | 0x10, SYSTEM[3])] + [
            (c[0], c[1], c[2] & 7 | kind, c[3]) for c in (META, DATA)]
        self.disks = [bytearray(SIZE) for _ in range(count)]

    def lost(self):
        return {0x80: 1, 0x100: 2}.get(self.kind, 0)

    def put(self, logical, raw):
        for start, size, kind, places in self.chunks:
            if not start <= logical < start + size:
                continue
            at = logical - start
            while raw:
                row, k, inside = 0, 0, at
                n = 65536 - at % 65536
                on = range(self.count)          # RAID1
                if kind & 0x1C8:
                    copies = 2 if kind & 0x40 else 1
                    wide = (self.count - self.lost()) // copies
                    row, k = divmod(at // 65536, wide)
                    inside = row * 65536 + at % 65536
                    on = [k * copies + i for i in range(copies)] \
                        if not self.lost() else [(row + k) % self.count]
                for i in on:
                    p = places[0] + inside
                    self.disks[i][p:p + len(raw[:n])] = raw[:n]
                at, raw = at + n, raw[n:]

    def parity(self):
        for start, size, kind, places in self.chunks:
            wide = self.count - self.lost()
            if not kind & 0x180:
                continue
            for row in range(-(-size // (65536 * wide))):
                at = places[0] + row * 65536
                total, q = 0, bytes(65536)
                for k in reversed(range(wide)):
                    d = bytes(self.disks[(row + k) % self.count][
                        at:at + 65536]).ljust(65536, b"\0")
                    total ^= int.from_bytes(d, "big")
                    q = (int.from_bytes(double(q), "big")
                         ^ int.from_bytes(d, "big")).to_bytes(65536, "big")
                for j, made in enumerate((total.to_bytes(65536, "big"), q)[
                        :self.lost()]):
                    self.disks[(row + wide + j) % self.count][
                        at:at + 65536] = made

    def stripes(self, places):
        return [(i + 1, places[0]) for i in range(self.count)]

    def finish(self, devices=1, log=0):
        super().finish(self.count, log)
        self.parity()
        out = []
        for i, disk in enumerate(self.disks):
            sb = bytearray(self.data[0x10000:0x11000])
            struct.pack_into("<Q", sb, 201, i + 1)
            sb[267:283] = bytes([i + 1]) * 16
            disk[0x10000:0x11000] = self.sum(sb)
            out.append(bytes(disk))
        return out


def build(csum=0, devices=1, log=0, spread=None):
    """`spread` is (number of devices, profile): a list of their images."""
    img = Spread(csum, *spread) if spread else Image(csum)
    c = CONTENT
    top = Tree(GEN)
    top.folder(256)

    # What was there before, in tree blocks that have been replaced.
    old = Tree(12)
    old.folder(256)
    at, n = img.store(c["gone"])
    del img.extents[at, 168, n]
    old.file(256, b"gone.bin", 300, 7000, [(0, extent(at, n, 0, n))])
    at, n = img.store(c["reused"])
    old.file(256, b"reused.bin", 301, 4096, [(0, extent(at, n, 0, n))])
    img.extents[at, 168, n] = struct.pack("<QQQ", 1, 15, 1)
    old.folder(302)
    old.name(256, b"gone-folder", 302, 2)
    old.file(302, b"inner.txt", 303, 100, [(0, inline(c["inner"]))])
    old.items[303, 24, 77] = named(0, 0, b"user.note", 8, b"left")
    old.file(256, b"old-name.txt", 304, 60, [(0, inline(c["new"]))])
    old.name(256, b"old-volume", 260, 2, 132)
    img.tree(5, old.items, 12)
    # The same files before that: an older name, which must not be used.
    older = Tree(9)
    older.file(256, b"first-name.bin", 300, 10, [(0, inline(b"0123456789"))])
    img.tree(5, older.items, 9)
    was = Tree(11)
    was.folder(256)
    was.file(256, b"old.txt", 257, 300, [(0, inline(c["old"]))])
    img.tree(260, was.items, 11)

    a, n = img.store(c["plain"][:6000])
    b, m = img.store(c["plain"][16384:])
    top.file(256, b"plain.bin", 257, len(c["plain"]), [
        (0, extent(a, n, 0, n)), (8192, extent(0, 0, 0, 8192)),
        (16384, extent(b, m, 0, m))])
    top.items[257, 24, 5] = named(0, 0, b"user.comment", 8, b"hello") + \
        named(0, 0, b"security.selinux", 8, b"ctx")
    top.file(256, b"inline.txt", 258, 500, [(0, inline(c["inline"]))])
    a, n = img.store(c["aside"][:4096])
    b, m = img.store(b"stale" * 1000)
    top.file(256, b"set-aside.bin", 259, 9096, [
        (0, extent(a, n, 0, n)), (4096, extent(b, m, 0, m, kind=2))])
    whole = 20480
    a, n = img.store(zlib.compress(c["zlib"].ljust(whole, b"\0")))
    # Two parts of one packed extent, as when the middle is written again.
    b, m = img.store(c["zlib"][8192:12288])
    top.file(256, b"zlib.bin", 261, 20000, [
        (0, extent(a, n, 0, 8192, whole, 1)), (8192, extent(b, m, 0, 4096)),
        (12288, extent(a, n, 12288, 8192, whole, 1))])
    a, n = img.store(lzo_file(c["lzo"]))
    top.file(256, b"lzo.bin", 262, 8000, [
        (0, extent(a, n, 0, 8192, 8192, 2))])
    a, n = img.store(zstd_raw(c["zstd"]))
    top.file(256, b"zstd.bin", 263, 9000, [
        (0, extent(a, n, 0, 12288, 12288, 3))])
    top.file(256, b"zlib-inline.txt", 264, 900, [
        (0, inline(zlib.compress(c["zinline"]), 900, 1))])
    top.file(256, b"link", 265, 9, [(0, inline(b"plain.bin"))], 0o120777, 7)
    top.file(256, b"new-name.txt", 304, 60, [(0, inline(c["new"]))])

    top.name(256, b"volume", 270, 2, 132)
    top.name(256, b"snapshot", 271, 2, 132)
    # Enough files that the tree has two levels.
    for i in range(60):
        top.file(256, b"many-%02d.txt" % i, 400 + i, 20,
                 [(0, inline(b"%020d" % i))])
    vol = Tree(GEN)
    vol.folder(256)
    a, n = img.store(c["in"])
    vol.file(256, b"in.txt", 257, 5000, [(0, extent(a, n, 0, n))])
    vol.name(256, b"nested", 272, 2, 132)
    nested = Tree(GEN)
    nested.folder(256)
    for num, tree in ((5, top), (270, vol), (271, vol), (272, nested)):
        img.subvolume(num, tree)
    for parent, num, name in ((5, 270, b"volume"), (5, 271, b"snapshot"),
                              (270, 272, b"nested")):
        img.roots[parent, 156, num] = struct.pack(
            "<QQH", 256, 1, len(name)) + name
    if log == "changes":
        log = changes(img, top, a, n)
    return img.finish(devices, log)


def changes(img, top, spare, spare_length):
    """A log with files that were made safe after the last full write:
    /fresh.txt is new, /renamed.txt was inline.txt, /zstd.bin is deleted, a
    block in the middle of plain.bin is new and its attribute is changed, and
    set-aside.bin is shorter. Returns the log's address."""
    log = Tree(GEN + 1)
    log.index = 900
    log.items[256, 1, 0] = inode(0, 0o40755, GEN + 1)
    where = {name: key for key, v in top.items.items() if key[1] == 96
             for name in (v[30:],)}
    gone = where[b"zstd.bin"][2]
    log.items[256, 72, gone] = struct.pack("<Q", gone)
    log.items[256, 72, 901] = struct.pack("<Q", LAST)
    log.file(256, b"fresh.txt", 600, 60, [(0, inline(CONTENT["new"]))])
    log.file(256, b"renamed.txt", 258, 500, [
        (0, inline(CONTENT["inline"]))])
    a, n = img.store(b"\x4D" * BLOCK, GEN + 1)
    log.items[257, 1, 0] = top.items[257, 1, 0]
    log.items[257, 24, 5] = named(0, 0, b"user.comment", 8, b"changed")
    log.items[257, 108, 4096] = extent(a, n, 0, n, gen=GEN + 1)
    log.items[259, 1, 0] = inode(4096, 0o100600, GEN + 1)
    for key in [k for k in log.items if k[1] == 84]:
        del log.items[key]              # not logged any more
    at, gen, level = img.tree(LAST - 5, log.items, GEN + 1)
    top = img.tree(LAST - 5, {(LAST - 5, 132, 5): bytes(160) + struct.pack(
        "<QQQQQQQI", gen, 0, at, 0, BLOCK, 0, 0, 1) + bytes(17)
        + bytes([0, level]) + bytes(200)}, GEN + 1)
    return top[0]
