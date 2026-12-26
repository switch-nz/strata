"""Builds small EROFS volumes, from the layout in the kernel's
fs/erofs/erofs_fs.h. crosscheck_erofs.py compares Strata with Linux on volumes
that mkfs.erofs made."""

import lzma
import struct
import zlib

BLOCK = 4096
KINDS = {"file": (0o100644, 1), "dir": (0o040755, 2),
         "symlink": (0o120777, 7), "pipe": (0o010600, 5)}


def lz4_literal(data):
    """`data` as an LZ4 block of literals alone."""
    n = len(data)
    if n < 15:
        return bytes([n << 4]) + data
    rest = n - 15
    return b"\xF0" + b"\xFF" * (rest // 255) + bytes([rest % 255]) + data


def lz4_run(byte, count):
    """`count` times one byte, as an LZ4 block that refers back."""
    rest = count - 1 - 5 - 4 - 15
    return b"\x1F" + byte + b"\1\0" + b"\xFF" * (rest // 255) \
        + bytes([rest % 255]) + b"\x50" + byte * 5


def pack(method, data):
    if method == 0:
        return lz4_literal(data) if len(set(data)) > 1 or len(data) < 40 \
            else lz4_run(data[:1], len(data))
    if method == 1:
        c = lzma.LZMACompressor(lzma.FORMAT_RAW, filters=[{
            "id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2,
            "dict_size": 65536}])
        raw = c.compress(data) + c.flush()
        return bytes([93 ^ 0xFF]) + raw[1:]
    if method == 2:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        return c.compress(data) + c.flush()
    # Zstandard, in one block that is stored.
    return b"\x28\xB5\x2F\xFD\xA0" + struct.pack("<I", len(data)) \
        + struct.pack("<I", 1 | len(data) << 3)[:3] + data


class Volume(object):
    """Put things in with file(), packed(), chunks(), folder() and link();
    finish() gives the volume."""

    def __init__(self, label=b"Vol", incompat=1, methods=0):
        self.label, self.incompat, self.methods = label, incompat, methods
        self.data = {}                  # block -> content
        self.next = 64                  # the first ones are for inodes
        self.meta = bytearray()         # from block 1 on
        self.root = {}
        self.folders = []
        self.hidden = 0
        self.xattrs = b""

    def blocks(self, raw):
        """Puts `raw` in whole blocks; the first of them."""
        at = self.next
        for i in range(0, len(raw), BLOCK):
            self.data[at + i // BLOCK] = raw[i:i + BLOCK].ljust(BLOCK, b"\0")
        self.next += max(1, -(-len(raw) // BLOCK))
        return at

    def inode(self, kind, layout, size, value, after=b"", xattrs=b"",
              short=False, links=1, uid=1001, when=1700000000):
        """`after` is what comes after the inode and its attributes, or makes
        that from the place it will be at."""
        self.meta += bytes(-len(self.meta) % 32)
        head = (32 if short else 64) + len(xattrs)
        make = after if callable(after) else lambda at: after
        while True:
            start = len(self.meta)
            tail = make(BLOCK + start + head)
            # The end of a file is not cut by the end of a block.
            if layout != 2 or (start + head) // BLOCK == (
                    start + head + max(0, len(tail) - 1)) // BLOCK:
                break
            self.meta += bytes(32)
        mode = KINDS[kind][0]
        count = (len(xattrs) - 12) // 4 + 1 if xattrs else 0
        if short:
            raw = struct.pack("<HHHHIIIIHHI", layout << 1, count, mode, links,
                              size, 0, value, 7, uid, 100, 0)
        else:
            raw = struct.pack("<HHHHQIIIIqII16x", layout << 1 | 1, count,
                              mode, 0, size, value, 7, uid, 100, when,
                              500000000, links)
        self.meta += raw + xattrs + tail
        return start // 32

    def put(self, name, nid, kind, folder=None):
        (self.root if folder is None else folder)[name.encode()] = (
            nid, KINDS[kind][1])
        return nid

    def file(self, name, data, folder=None, inline=True, kind="file", **more):
        whole = len(data) // BLOCK * BLOCK if inline else len(data)
        inline = inline and whole < len(data)
        at = self.blocks(data[:whole]) if whole else 0xFFFFFFFF
        return self.put(name, self.inode(
            kind, 2 if inline else 0, len(data), at,
            data[whole:] if inline else b"", **more), kind, folder)

    def link(self, name, target, folder=None):
        return self.file(name, target, folder, kind="symlink")

    def folder(self, name, folder=None):
        rows = {}
        self.folders.append((name, rows, folder))
        return rows

    def chunks(self, name, size, places, bits=0, wide=False):
        """`places`: the first block of each chunk, None for a hole, or
        (device, block)."""
        self.incompat |= 4
        raw = b""
        for p in places:
            device, p = p if isinstance(p, tuple) else (0, p)
            p = 0xFFFFFFFF if p is None else p
            raw += struct.pack("<HHI", 0, device, p) if wide \
                else struct.pack("<I", p)
        return self.put(name, self.inode(
            "file", 4, size, bits | (0x20 if wide else 0),
            lambda at: bytes(-at % 8) + raw), "file")

    def pieces(self, data, cuts, method):
        """[(start, kind, block, blocks)] of `data` cut at `cuts`; method is
        a number, or None for a piece that is not compressed."""
        out = []
        for start, end in zip(cuts, cuts[1:] + [len(data)]):
            how = method(start) if callable(method) else method
            part = data[start:end]
            raw = part if how is None else pack(how, part)
            if how is not None:
                raw = bytes(-len(raw) % BLOCK) + raw
            out.append((start, 0 if how is None else 1, self.blocks(raw),
                        -(-len(raw) // BLOCK)))
        return out

    def packed(self, name, data, cuts, method=0, short=True, big=False,
               dense=False, hidden_end=False, inline_end=False, turned=False):
        """A compressed file, cut in pieces that start at `cuts`."""
        end = None
        rows = self.pieces(data, cuts, method)
        advise = (1 if dense else 0) | (6 if big else 0) | (
            0x10 if turned else 0)
        first = 0
        if hidden_end:
            advise |= 0x20
            first, rows[-1] = hidden_end, rows[-1][:2] + (0, 1)
        if inline_end:
            end = pack(method, data[cuts[-1]:])
            advise |= 8
            first = len(end) << 16
            rows[-1] = rows[-1][:2] + (0, 1)
        self.methods |= 1 << (method if isinstance(method, int) else 0)
        count = -(-len(data) // BLOCK)
        parts = [None] * count
        for n, (start, kind, block, blocks) in enumerate(rows):
            parts[start // BLOCK] = kind, start % BLOCK, block, blocks
        index, last = [], 0
        for n, p in enumerate(parts):   # (type, place or number, block)
            if p:
                last = n
                index.append(p)
            elif n == last + 1 and big:
                index.append((2, 0x800 | parts[last][3], 0, 0))
            else:
                index.append((2, n - last, 0, 0))
        head = struct.pack("<IHBB", first, advise,
                           method if isinstance(method, int) else 0, 0)

        def after(at):
            pad = bytes(-at % 8)
            out = pad + head + (_short(index, at + len(pad) + 8, dense, big)
                                if short else bytes(8) + b"".join(
                                    struct.pack("<HHI", k, p, b) if k != 2
                                    else struct.pack("<HHHH", 2, 0, p, 0)
                                    for k, p, b, _ in index))
            return out + (end or b"")
        return self.put(name, self.inode(
            "file", 3 if short else 1, len(data), 0, after), "file")

    def in_hidden(self, name, size, place):
        """A file that is wholly in the hidden one."""
        return self.put(name, self.inode(
            "file", 3, size, 0, lambda at: bytes(-at % 8) + struct.pack(
                "<Q", place | 1 << 63)), "file")

    def _folder(self, rows, nid, parent):
        rows = sorted(set(rows.items()) | {
            (b".", (nid, 2)), (b"..", (parent, 2))})
        out, part = b"", []

        def close():
            at = 12 * len(part)
            head = names = b""
            for name, (num, kind) in part:
                head += struct.pack("<QHBB", num, at + len(names), kind, 0)
                names += name
            return head + names
        for row in rows:
            if sum(12 + len(n) for n, _ in part + [row]) > BLOCK:
                out += close().ljust(BLOCK, b"\0")
                part = []
            part.append(row)
        return out + close()

    def finish(self):
        # A folder's number must be known to those in it, so all are given
        # room first.
        made, todo = {id(self.root): None}, []
        for rows in [self.root] + [f[1] for f in self.folders]:
            fill = {n.encode(): (0, 2) for n, _, home in self.folders
                    if (self.root if home is None else home) is rows}
            size = len(self._folder({**rows, **fill}, 0, 0))
            at = self.blocks(bytes(size))
            nid = self.inode("dir", 0, size, at, links=2)
            made[id(rows)] = nid
            todo.append((rows, at, nid))
        parents = {id(self.root): made[id(self.root)]}
        for name, rows, home in self.folders:
            home = self.root if home is None else home
            home[name.encode()] = made[id(rows)], 2
            parents[id(rows)] = made[id(home)]
        for rows, at, nid in todo:
            raw = self._folder(rows, nid, parents[id(rows)])
            for i in range(0, len(raw), BLOCK):
                self.data[at + i // BLOCK] = raw[i:i + BLOCK].ljust(
                    BLOCK, b"\0")
        assert len(self.meta) <= 60 * BLOCK
        shared = 0
        if self.xattrs:
            shared = self.blocks(self.xattrs)
        out = bytearray(self.next * BLOCK)
        out[BLOCK:BLOCK + len(self.meta)] = self.meta
        for n, raw in self.data.items():
            out[n * BLOCK:(n + 1) * BLOCK] = raw
        config = b""
        if self.methods:
            self.incompat |= 2
            for n, raw in enumerate((struct.pack("<HH10x", 65535, 16),
                                     struct.pack("<IH8x", 65536, 0),
                                     struct.pack("<B5x", 15),
                                     struct.pack("<BB4x", 0, 0))):
                if self.methods >> n & 1:
                    config += struct.pack("<H", len(raw)) + raw
                    config += bytes(-len(config) % 4)
        sb = bytearray(128)
        struct.pack_into("<4sIIBBHQQIIII", sb, 0, b"\xE2\xE1\xF5\xE0", 0, 1,
                         12, 0, made[id(self.root)], 9, 1600000000, 7,
                         self.next, 1, shared)
        sb[48:64] = bytes(range(16))
        sb[64:64 + len(self.label)] = self.label
        struct.pack_into("<IH", sb, 80, self.incompat, self.methods)
        struct.pack_into("<Q", sb, 96, self.hidden)
        out[1024:1152] = sb
        out[1152:1152 + len(config)] = config
        return seal(out)


def seal(out):
    """Sets the superblock's checksum."""
    from engine.vhdx import crc32c
    out = bytearray(out)
    out[1028:1032] = bytes(4)
    struct.pack_into("<I", out, 1028, crc32c(bytes(out[1024:4096]))
                     ^ 0xFFFFFFFF)
    return bytes(out)


def _short(index, at, dense, big):
    """The index in packs of 2 (8 bytes) and of 16 (32 bytes)."""
    first = (32 - at % 32) // 4 & 7
    middle = (len(index) - first) // 16 * 16 \
        if dense and first < len(index) else 0
    out, n = b"", 0
    while n < len(index):
        size = 16 if first <= n < first + middle else 2
        each = 14 if size == 16 else 16
        part = index[n:n + size]
        value, base, blocks = 0, None, 0
        for i, (kind, place, block, count) in enumerate(part):
            if kind == 2:
                if place & 0x800:
                    blocks += place & 0x7FF
                elif i == size - 1:
                    # The last says how far it is to the next one instead.
                    ahead = 1
                    while n + i + ahead < len(index) and \
                            index[n + i + ahead][0] == 2:
                        ahead += 1
                    place = ahead
            else:
                if base is None:
                    # What the blocks counted from this pack's start give.
                    base = block - blocks - (0 if big else 1)
            value |= (kind << 12 | place) << i * each
        out += (value.to_bytes(size * each // 8, "little")
                + struct.pack("<I", (base or 0) & 0xFFFFFFFF))
        n += size
    return out


def attributes(rows, shared=()):
    """The area after an inode: [(number of the first part, rest, value)]."""
    out = struct.pack("<IB7x", 0, len(shared)) + struct.pack(
        "<%dI" % len(shared), *shared)
    for space, name, value in rows:
        out += attribute(space, name, value)
    return out


def attribute(space, name, value):
    raw = struct.pack("<BBH", len(name), space, len(value)) + name + value
    return raw + bytes(-len(raw) % 4)
