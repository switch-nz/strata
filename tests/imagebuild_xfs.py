"""Build small synthetic XFS images in memory, version 4 or 5.

Written from the layout in the kernel's xfs_format.h and xfs_da_format.h.
Two allocation groups of 100 blocks of 1024 bytes. A group is not a power of
two long, so a packed block number (group << 7 | block) is not a count from
the start of the volume, as on nearly every real one. Checksums are left at
zero; the reader does not use them.

    /                 folder kept in its inode
    /plain.bin        two extents with a hole between, in both groups
    /set-aside.bin    one block written, two set aside and never written
    /tree.bin         mapped by a tree: a root in the inode, one leaf
    /link             symbolic link kept in its inode
    /far-link         symbolic link in a block of its own
    /folder/          folder in a block: kept.txt, and the names left of
                      gone.txt (freed inode), taken.txt (inode used again)
                      and moved.txt (still there, as kept.txt)
    /large/           folder in blocks with an index: one.txt
"""

import struct

BLOCK = 1024
AGBLOCKS = 100
AGBLKLOG = 7
MTIME = 1700000000
UUID = bytes(range(16))

INO = {"root": 160, "plain": 161, "aside": 162, "tree": 163, "link": 164,
       "farlink": 165, "folder": 166, "kept": 167, "gone": 168, "taken": 169,
       "large": 170, "one": 171}
FAR = "somewhere/" * 40
LOG = 60            # block of the log, 16 blocks long


def text(tag, n):
    return ("".join("%s %05d\n" % (tag, i) for i in range(n // 8 + 1))
            .encode()[:n])


CONTENT = {"plain": text("pl", 1500) + bytes(548) + text("ag", 1000),
           "aside": text("as", 900) + bytes(2100),
           "tree": text("t1", 1024) + bytes(1024) + text("t2", 700),
           "kept": text("ke", 100), "gone": text("go", 1300),
           "taken": text("ta", 50), "one": text("on", 60)}


def fsb(ag, block):
    return ag << AGBLKLOG | block


def extent(logical, block, count, unwritten=False):
    return struct.pack(">QQ", int(unwritten) << 63 | logical << 9
                       | block >> 43, (block << 21 | count) & (1 << 64) - 1)


class Image(object):
    def __init__(self, v5=True, clean=True, ftype=True):
        self.v5, self.ftype = v5, ftype
        self.isize = 512 if v5 else 256
        self.inoblog = 1 if v5 else 2
        self.data = bytearray(2 * AGBLOCKS * BLOCK)
        self.superblock()
        self.log(clean)

    def at(self, block):
        return ((block >> AGBLKLOG) * AGBLOCKS
                + (block & (1 << AGBLKLOG) - 1)) * BLOCK

    def put(self, block, payload):
        at = self.at(block)
        self.data[at:at + len(payload)] = payload

    def superblock(self):
        sb = bytearray(512)
        struct.pack_into(">4sIQ", sb, 0, b"XFSB", BLOCK, 2 * AGBLOCKS)
        sb[32:48] = UUID
        struct.pack_into(">QQ", sb, 48, LOG, INO["root"])
        struct.pack_into(">IIIIHHHH", sb, 84, AGBLOCKS, 2, 0, 16,
                         0xA000 | (5 if self.v5 else 4), 512, self.isize,
                         1 << self.inoblog)
        sb[108:120] = b"strata-xfs\0\0"
        struct.pack_into(">5B", sb, 120, 10, 9, 9 if self.v5 else 8,
                         self.inoblog, AGBLKLOG)
        struct.pack_into(">QQQ", sb, 128, 64, 50, 20)
        if self.v5:
            struct.pack_into(">I", sb, 216, int(self.ftype))
        else:
            struct.pack_into(">I", sb, 200, 0x200 if self.ftype else 0)
        self.data[:512] = sb

    def log(self, clean):
        """One record in the log's first pass: the one that says the volume
        was unmounted, or one with a change."""
        rec = bytearray(1024)
        struct.pack_into(">IIII", rec, 0, 0xFEEDBABE, 1, 2, 512)
        struct.pack_into(">I", rec, 40, 1)
        struct.pack_into(">I", rec, 320, 32768)
        struct.pack_into(">IIBB", rec, 512, 1, 8, 0xAA, 0x20 if clean else 2)
        struct.pack_into(">I", rec, 512, 1)
        self.put(LOG, rec)

    def inode(self, num, mode, fmt, fork, size=0, nextents=0, attr=None,
              nattr=0, aformat=1, links=1, gen=1, times=MTIME, flags2=0):
        raw = bytearray(self.isize)
        base = 176 if self.v5 else 100
        struct.pack_into(">2sHBBHIII", raw, 0, b"IN", mode,
                         3 if self.v5 else 2, fmt, 0, 70000, 1000, links)
        for at in (32, 40, 48) + ((144,) if self.v5 else ()):
            if flags2 & 8:
                struct.pack_into(">Q", raw, at, (times + (1 << 31))
                                 * 10 ** 9 + 123456789)
            else:
                struct.pack_into(">iI", raw, at, times, 123456789)
        forkoff = 0
        if attr is not None:
            forkoff = (self.isize - base - 80) // 8
            at = base + forkoff * 8
            raw[at:at + len(attr)] = attr
        struct.pack_into(">QQIIHBB", raw, 56, size, 0, 0, nextents, nattr,
                         forkoff, aformat)
        struct.pack_into(">I", raw, 92, gen)
        if self.v5:
            struct.pack_into(">QQ", raw, 120, flags2, 0)
            struct.pack_into(">Q", raw, 152, num)
        raw[base:base + len(fork)] = fork
        block, slot = divmod(num, 1 << self.inoblog)
        at = self.at(block) + slot * self.isize
        self.data[at:at + self.isize] = raw

    def file(self, num, extents, size, **kw):
        self.inode(num, 0o100644, 2, b"".join(extents), size, len(extents),
                   **kw)

    def shortform(self, parent, names):
        out = struct.pack(">BBI", len(names), 0, parent)
        for i, (name, num, kind) in enumerate(names):
            out += struct.pack(">BH", len(name), 0x60 + i * 16) + name + (
                bytes([kind]) if self.ftype else b"") + struct.pack(">I", num)
        return out

    def dir_entry(self, at, name, num, kind):
        body = struct.pack(">QB", num, len(name)) + name + (
            bytes([kind]) if self.ftype else b"")
        size = len(body) + 2 + 7 & ~7
        return body.ljust(size - 2, b"\0") + struct.pack(">H", at)

    def dir_block(self, entries, single=True):
        """`entries` are (name, inode, type) or, for a deleted one, with True
        after that."""
        if self.v5:
            out = (b"XDB3" if single else b"XDD3").ljust(64, b"\0")
        else:
            out = (b"XD2B" if single else b"XD2D").ljust(16, b"\0")
        gap = None
        for e in entries:
            raw = bytearray(self.dir_entry(len(out), *e[:3]))
            if len(e) > 3:
                raw[:4] = struct.pack(">HH", 0xFFFF, len(raw))
                if gap is not None:     # joins the free space before it
                    size = len(out) + len(raw) - gap
                    raw[-2:] = struct.pack(">H", gap)
                    out = out[:gap + 2] + struct.pack(">H", size) \
                        + out[gap + 4:]
                else:
                    gap = len(out)
            else:
                gap = None
            out += bytes(raw)
        end = BLOCK - (8 + 8 * len(entries) if single else 0)
        if gap is None:
            gap = len(out)
            out += struct.pack(">HH", 0xFFFF, end - gap)
        else:
            out = out[:gap + 2] + struct.pack(">H", end - gap) + out[gap + 4:]
        out = out.ljust(end - 2, b"\0") + struct.pack(">H", gap)
        if single:
            out += bytes(8 * len(entries)) + struct.pack(
                ">II", len(entries), 0)
        return out

    def map_block(self, level, records):
        head = struct.pack(">4sHHQQ", b"BMA3" if self.v5 else b"BMAP", level,
                           len(records), (1 << 64) - 1, (1 << 64) - 1)
        return head.ljust(72 if self.v5 else 24, b"\0") + b"".join(records)


def build(v5=True, clean=True, ftype=True):
    img = Image(v5, clean, ftype)
    img.inode(INO["root"], 0o040755, 1, img.shortform(INO["root"], [
        (b"plain.bin", INO["plain"], 1), (b"set-aside.bin", INO["aside"], 1),
        (b"tree.bin", INO["tree"], 1), (b"link", INO["link"], 7),
        (b"far-link", INO["farlink"], 7), (b"folder", INO["folder"], 2),
        (b"large", INO["large"], 2)]), links=4)
    struct_size = len(img.shortform(INO["root"], [
        (b"plain.bin", 1, 1), (b"set-aside.bin", 1, 1), (b"tree.bin", 1, 1),
        (b"link", 1, 7), (b"far-link", 1, 7), (b"folder", 1, 2),
        (b"large", 1, 2)]))
    block, slot = divmod(INO["root"], 1 << img.inoblog)
    struct.pack_into(">Q", img.data, img.at(block) + slot * img.isize + 56,
                     struct_size)

    img.put(fsb(0, 10), CONTENT["plain"][:1500])
    img.put(fsb(1, 5), CONTENT["plain"][2048:])
    img.file(INO["plain"], [extent(0, fsb(0, 10), 2), extent(2, fsb(1, 5), 1)],
             3048, attr=struct.pack(">HBB", 40, 2, 0)
             + struct.pack(">BBB", 7, 5, 0) + b"comment" + b"hello"
             + struct.pack(">BBB", 7, 3, 4) + b"selinux" + b"ctx",
             flags2=8 if v5 else 0)
    img.put(fsb(0, 12), CONTENT["aside"][:900])
    img.put(fsb(0, 13), b"stale" * 400)
    img.file(INO["aside"], [extent(0, fsb(0, 12), 1),
                            extent(1, fsb(0, 13), 2, True)], 3000)
    img.put(fsb(1, 7), CONTENT["tree"][:1024])
    img.put(fsb(1, 9), CONTENT["tree"][2048:])
    img.put(fsb(1, 8), img.map_block(0, [extent(0, fsb(1, 7), 1),
                                         extent(2, fsb(1, 9), 1)]))
    space = img.isize - (176 if v5 else 100)
    most = (space - 4) // 16
    root = struct.pack(">HHQ", 1, 1, 0).ljust(4 + most * 8, b"\0") + \
        struct.pack(">Q", fsb(1, 8))
    img.inode(INO["tree"], 0o100600, 3, root, 2748, 2)
    img.inode(INO["link"], 0o120777, 1, b"plain.bin", 9)
    far = FAR.encode()
    img.put(fsb(0, 16), (struct.pack(">4sII", b"XSLM", 0, len(far))
                         .ljust(56, b"\0") if v5 else b"") + far)
    img.inode(INO["farlink"], 0o120777, 2, extent(0, fsb(0, 16), 1),
              len(far), 1)

    img.put(fsb(0, 17), img.dir_block([
        (b".", INO["folder"], 2), (b"..", INO["root"], 2),
        (b"gone.txt", INO["gone"], 1, True),
        (b"moved.txt", INO["kept"], 1, True),
        (b"kept.txt", INO["kept"], 1),
        (b"taken.txt", INO["taken"], 1, True)]))
    img.inode(INO["folder"], 0o040700, 2, extent(0, fsb(0, 17), 1), BLOCK, 1,
              links=2)
    img.put(fsb(0, 18), CONTENT["kept"])
    img.file(INO["kept"], [extent(0, fsb(0, 18), 1)], 100)
    img.put(fsb(0, 19), CONTENT["gone"])
    # A freed inode: no type, no size, and the block list still in it.
    img.inode(INO["gone"], 0, 2, extent(0, fsb(0, 19), 2), 0, 0, links=0,
              times=MTIME + 500)
    img.put(fsb(0, 21), CONTENT["taken"])
    img.file(INO["taken"], [extent(0, fsb(0, 21), 1)], 50)

    img.put(fsb(0, 22), img.dir_block([
        (b".", INO["large"], 2), (b"..", INO["root"], 2)], False))
    img.put(fsb(1, 22), img.dir_block([(b"one.txt", INO["one"], 1)], False))
    img.put(fsb(1, 23), b"index")
    img.inode(INO["large"], 0o040700, 2, extent(0, fsb(0, 22), 1)
              + extent(1, fsb(1, 22), 1)
              + extent((1 << 35) // BLOCK, fsb(1, 23), 1), 2 * BLOCK, 3,
              links=2)
    img.put(fsb(0, 24), CONTENT["one"])
    img.file(INO["one"], [extent(0, fsb(0, 24), 1)], 60)
    return bytes(img.data)


def with_attributes(v5=True):
    """build() with plain.bin's attributes in blocks: one kept in the leaf
    and one whose value has a block of its own."""
    img = Image(v5)
    img.data = bytearray(build(v5))
    head = 80 if v5 else 32
    leaf = bytearray(BLOCK)
    struct.pack_into(">IIH", leaf, 0, 0, 0, 0x3BEE if v5 else 0xFBEE)
    struct.pack_into(">H", leaf, 56 if v5 else 12, 2)
    struct.pack_into(">IHB", leaf, head, 1, 900, 1)
    struct.pack_into(">IHB", leaf, head + 8, 2, 950, 2)
    leaf[900:913] = struct.pack(">HB", 6, 4) + b"near" + b"inside"
    leaf[950:962] = struct.pack(">IIB", 1, 700, 3) + b"far"
    img.put(fsb(0, 30), leaf)
    value = text("v", 700)
    img.put(fsb(0, 31), (struct.pack(">4sII", b"XARM", 0, 700)
                         .ljust(56, b"\0") if v5 else b"") + value)
    img.file(INO["plain"], [extent(0, fsb(0, 10), 2),
                            extent(2, fsb(1, 5), 1)], 3048,
             attr=extent(0, fsb(0, 30), 2), nattr=1, aformat=2)
    return bytes(img.data), value
