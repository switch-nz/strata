"""Build small UFS volumes and BSD disklabels, from the layout in FreeBSD's
sys/ufs/ffs/fs.h, sys/ufs/ufs/dinode.h, sys/ufs/ufs/dir.h and sys/disk/bsd.h.
crosscheck_ufs.py compares Strata with volumes that makefs and FreeBSD made."""

import struct

MAGIC = {1: 0x011954, 2: 0x19540119}
MODES = {"file": 0o100644, "dir": 0o040755, "symlink": 0o120777}
KINDS = {"file": 8, "dir": 4, "symlink": 10}


class Volume(object):
    """Files are put in with file(), folder() and link(), names left behind
    by gone(), and finish() gives the volume."""

    def __init__(self, version=2, order="<", block=8192, per_block=8, groups=2,
                 group_blocks=128, inodes=128, clean=1, flags=0, label="Vol",
                 new_folders=True):
        self.version, self.order = version, order
        self.block, self.per_block = block, per_block
        self.frag = block // per_block
        self.groups, self.per_group = groups, inodes
        self.group_size = group_blocks * per_block
        self.clean, self.flags, self.label = clean, flags, label
        self.new_folders = new_folders
        self.isize = 256 if version == 2 else 128
        first = 65536 if version == 2 else 8192
        step = lambda at: -(-at // block) * per_block   # noqa: E731
        self.first = first
        self.super_at = step(first + 1376)
        self.group_at = self.super_at + per_block
        self.inodes_at = self.group_at + per_block
        self.data_at = self.inodes_at + step(inodes * self.isize)
        self.old_step = 8 if version == 1 else 0
        self.old_mask = -4 if version == 1 else -1
        self.out = bytearray(groups * self.group_size * self.frag)
        self.next, self.inode = self.data_at, 3
        self.entries = {2: [(b".", 2, 4), (b"..", 2, 4)]}
        self.nodes = {}

    def start(self, group):
        return group * self.group_size + self.old_step * (
            group & ~self.old_mask)

    def inode_offset(self, num):
        g, n = divmod(num, self.per_group)
        return (self.start(g) + self.inodes_at) * self.frag + n * self.isize

    def take(self, frags):
        """Room for `frags`, a whole block on a block's boundary."""
        if frags == self.per_block or self.next % self.per_block + frags \
                > self.per_block:
            self.next = -(-self.next // self.per_block) * self.per_block
        at = self.next
        group = (at - 1) // self.group_size
        if at + frags > (group + 1) * self.group_size:
            at = self.start(group + 1) + self.data_at
        self.next = at + frags
        return at

    def put(self, at, data):
        self.out[at * self.frag:at * self.frag + len(data)] = data

    def pointers(self, values):
        return struct.pack(self.order + ("%dq" if self.version == 2 else "%di")
                           % len(values), *values)

    def store(self, data, holes=()):
        """The 15 block pointers of `data`, and the fragments used."""
        size, blocks = self.block, []
        count = -(-len(data) // size)
        for n in range(count):
            part = data[n * size:(n + 1) * size]
            if n in holes:
                blocks.append(0)
                continue
            frags = -(-len(part) // self.frag) if count <= 12 \
                else self.per_block
            at = self.take(frags)
            self.put(at, part)
            blocks.append(at)
        direct = blocks[:12] + [0] * (12 - len(blocks[:12]))
        each = size // (8 if self.version == 2 else 4)

        def tree(rest, level):
            if not any(rest):
                return 0
            span = each ** (level - 1)
            rows = rest if level == 1 else [
                tree(rest[i:i + span], level - 1)
                for i in range(0, len(rest), span)]
            at = self.take(self.per_block)
            self.put(at, self.pointers(rows + [0] * (each - len(rows))))
            return at
        rest = blocks[12:]
        return direct + [tree(rest[:each], 1), tree(
            rest[each:each + each * each], 2), 0]

    def node(self, num, kind, size, pointers, mode=None, xattrs=b"", flags=0,
             inline=b"", links=1, when=1700000000):
        o, mode = self.order, MODES[kind] if mode is None else mode
        where = (inline or self.pointers(pointers)).ljust(
            15 * (8 if self.version == 2 else 4), b"\0")
        blocks = 0 if inline else 1
        if self.version == 2:
            attr = [0, 0]
            if xattrs:
                attr[0] = self.take(-(-len(xattrs) // self.frag))
                self.put(attr[0], xattrs)
            raw = struct.pack(o + "HhIIIQQqqqqiiiiIIIi", mode, links, 1001,
                              1002, 0, size, blocks, when + 1, when, when + 2,
                              when - 5, 500000000, 0, 0, 0, num * 7, 0, flags,
                              len(xattrs)) + struct.pack(o + "2q", *attr) \
                + where
        else:
            raw = struct.pack(o + "HhHHQ6i", mode, links, 1001, 1002, size,
                              when + 1, 0, when, 500000000, when + 2, 0) \
                + where + struct.pack(o + "5I", flags, blocks, num * 7, 1001,
                                      1002)
        at = self.inode_offset(num)
        self.out[at:at + self.isize] = raw.ljust(self.isize, b"\0")

    def _new(self, folder, name, kind, num=None):
        if num is None:
            num, self.inode = self.inode, self.inode + 1
        self.entries[folder].append((name.encode(), num, KINDS[kind]))
        return num

    def file(self, name, data, folder=2, holes=(), **more):
        num = self._new(folder, name, "file")
        self.node(num, "file", len(data), self.store(data, holes), **more)
        return num

    def link(self, name, target, folder=2):
        num = self._new(folder, name, "symlink")
        short = len(target) < (120 if self.version == 2 else 60)
        self.node(num, "symlink", len(target),
                  [] if short else self.store(target),
                  inline=target if short else b"")
        return num

    def folder(self, name, folder=2):
        num = self._new(folder, name, "dir")
        self.entries[num] = [(b".", num, 4), (b"..", folder, 4)]
        return num

    def gone(self, name, kind="file", folder=2, num=None):
        """A name that was deleted, after the ones that are there."""
        num = self._new(folder, name, kind, num)
        self.entries[folder][-1] += (True,)
        return num

    def _record(self, name, num, kind, size):
        if self.new_folders:
            head = struct.pack(self.order + "IHBB", num, size, kind, len(name))
        else:
            head = struct.pack(self.order + "IHH", num, size, len(name))
        return (head + name + b"\0").ljust(8 + len(name) + 4 & ~3, b"\0")

    def _folder(self, rows):
        """Folder sectors of 512 bytes; an entry that is gone belongs to the
        room of the one before it, or loses its number when it is the first."""
        out, sector = b"", []

        def close():
            data = b""
            for name, num, kind, *gone in sector:
                need = 8 + len(name) + 4 & ~3
                if gone and data:
                    data += self._record(name, num, kind, need)
                    continue
                data += self._record(name, 0 if gone else num, kind, need)
            data = bytearray(data.ljust(512, b"\0"))
            # Set the lengths: each live entry reaches to the next one.
            at, live = 0, []
            for name, num, kind, *gone in sector:
                if not gone or at == 0:
                    live.append(at)
                at += 8 + len(name) + 4 & ~3
            for a, b in zip(live, live[1:] + [512]):
                struct.pack_into(self.order + "H", data, a + 4, b - a)
            return bytes(data)
        used = 0
        for row in rows:
            need = 8 + len(row[0]) + 4 & ~3
            if used + need > 512:
                out += close()
                sector, used = [], 0
            sector.append(row)
            used += need
        return out + close()

    def finish(self):
        for num, rows in self.entries.items():
            data = self._folder(rows)
            self.node(num, "dir", len(data), self.store(data), links=2)
        o = self.order
        sb = bytearray(1376)
        total = len(self.out) // self.frag
        struct.pack_into(o + "8i", sb, 8, self.super_at, self.group_at,
                         self.inodes_at, self.data_at, self.old_step,
                         self.old_mask, 1700000000, total)
        struct.pack_into(o + "4i", sb, 44, self.groups, self.block, self.frag,
                         self.per_block)
        struct.pack_into(o + "i", sb, 104, 1376)
        struct.pack_into(o + "2i", sb, 116, self.block // (
            8 if self.version == 2 else 4), self.block // self.isize)
        sb[144:152] = b"\1\2\3\4\5\6\7\x08"
        struct.pack_into(o + "2i", sb, 184, self.per_group, self.group_size)
        sb[209], sb[211] = self.clean, 0x80
        sb[212:216] = b"/mnt"
        sb[680:680 + len(self.label)] = self.label.encode()
        struct.pack_into(o + "q", sb, 1000, self.first)
        struct.pack_into(o + "qq", sb, 1072, 1700000009, total)
        struct.pack_into(o + "I", sb, 1312, self.flags)
        struct.pack_into(o + "2i", sb, 1320, 120 if self.version == 2 else 60,
                         2 if self.new_folders else 0)
        struct.pack_into(o + "I", sb, 1372, MAGIC[self.version])
        self.out[self.first:self.first + 1376] = sb
        for g in range(self.groups):
            self.put(self.start(g) + self.super_at, sb)
            self.put(self.start(g) + self.group_at, struct.pack(
                o + "IIII", 0, 0x090255, 0, g))
        return bytes(self.out)


def with_journal(old, new, order="<", version=2, blocks=64, at_end=False,
                 extra=(), start=0, split=5, size=512, turn=0):
    """`old`, with what `new` has otherwise waiting in a NetBSD journal of
    `blocks` blocks. The first records have older data for the same places.
    `extra` are (first sector, sectors) that are logged and then revoked,
    `start` is where in the journal's ring the first record begins."""
    first = 65536 if version == 2 else 8192
    out, new = bytearray(old), bytearray(new)
    ring, end = (blocks - 2) * size, len(out)
    at = end if at_end else end - blocks * size
    assert at_end or not any(out[at:])
    for raw in (out, new):
        raw[first + 864:first + 866] = bytes((1, 1 if at_end else 2))
        struct.pack_into(order + "4Q", raw, first + 872, at // size, blocks,
                         size, 0 if at_end else 3)
        flags, = struct.unpack_from(order + "I", raw, first + 1312)
        struct.pack_into(order + "I", raw, first + 1312, flags | 0x100)
        raw[first + 209] = 2
    if at_end:
        out += bytes(blocks * size)
    places = [n for n in range(end // 512)
              if out[n * 512:n * 512 + 512] != new[n * 512:n * 512 + 512]]
    log = b""

    def record(kind, rows):
        body = b"".join(data for _, _, data in rows)
        body += bytes(-len(body) % size)
        head = struct.pack(order + "Iiii", kind, size + len(body), len(rows),
                           0) + b"".join(
            struct.pack(order + "qii", n, 0, length) for n, length, _ in rows)
        return head.ljust(size, b"\0") + body
    log += record(0x5741424F, [(n, 512, b"\xEE" * 512) for n in places[:3]]
                  + [(n, k * 512, b"\xDD" * 512 * k) for n, k in extra])
    if extra:
        log += record(0x5741424E, [(n, k * 512, b"") for n, k in extra])
    log += struct.pack(order + "IiiiII", 0x5741424D, size, 1, 1, 9,
                       0).ljust(size, b"\0")
    for i in range(0, len(places), split):
        log += record(0x5741424F, [
            (n, 512, bytes(new[n * 512:n * 512 + 512]))
            for n in places[i:i + split]])
    assert len(log) < ring, (len(log), ring)
    circle = bytearray(b"\xCC" * ring)
    for i in range(0, len(log), size):
        where = (start * size + i) % ring
        circle[where:where + size] = log[i:i + size]
    tail = 2 * size + start * size
    head = 2 * size + (start * size + len(log)) % ring

    def header(generation, head, tail):
        return struct.pack(
            order + "IiIIiiQIIIIqqqq", 0x5741424C, size, 0, generation, 0, 0,
            1700000000, 0, 1, size.bit_length() - 1, 9, head, tail, 2 * size,
            ring).ljust(size, b"\0")
    heads = [header(8, tail, tail), header(9, head, tail)]
    out[at:at + 2 * size] = b"".join(heads[::-1] if turn else heads)
    out[at + 2 * size:at + blocks * size] = circle
    return bytes(out)


def attributes(rows, order="<"):
    """An area of extended attributes: [(1 for user or 2, name, value)]."""
    out = b""
    for space, name, value in rows:
        head = 7 + len(name) + 7 & ~7
        pad = -len(value) % 8
        out += (struct.pack(order + "IBBB", head + len(value) + pad, space,
                            pad, len(name)) + name).ljust(head, b"\0")
        out += value + bytes(pad)
    return out


def disklabel(rows, order="<", openbsd=False):
    """A label with `rows` of (type, first sector, sectors), a to h."""
    raw = bytearray(148 + 16 * len(rows))
    struct.pack_into(order + "I", raw, 0, 0x82564557)
    struct.pack_into(order + "I", raw, 40, 512)
    struct.pack_into(order + "H", raw, 114, 1 if openbsd else 0)
    struct.pack_into(order + "I", raw, 132, 0x82564557)
    struct.pack_into(order + "H", raw, 138, len(rows))
    for n, (kind, first, size) in enumerate(rows):
        struct.pack_into(order + "IIHHB", raw, 148 + 16 * n,
                         size & 0xFFFFFFFF, first & 0xFFFFFFFF,
                         first >> 32 if openbsd else 2048,
                         size >> 32 if openbsd else 0, kind)
    total = 0
    for word in struct.unpack(order + "%dH" % (len(raw) // 2), bytes(raw)):
        total ^= word
    struct.pack_into(order + "H", raw, 136, total)
    return bytes(raw)
