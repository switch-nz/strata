"""LVM2 volumes with a cache on a faster disk in front of them.

The cache can hold data that the volume behind it does not have yet, so such a
volume is read through the kernel's own record of what is in the cache:

- dm-cache: a table with a value for each block of the cache, which says which
  block of the volume is in it. It is kept as an array in the same kind of
  tree as a thin pool's.
- dm-writecache: a list with, for each block of the cache, the sector of the
  volume that is in it and a number that is higher the later it was written.

Without the disk that has the cache, a volume is read only if everything was
also written to the volume behind it at once (LVM's "writethrough")."""

import struct

from .lvm import Body, PieceReader, Refused, Spot, cut, spans
from .vhdx import crc32c

SECTOR = 512
BLOCK = 4096
CACHE_MAGIC = 0o6142003
SUPER_XOR, INDEX_XOR, ARRAY_XOR = 9031977, 121107, 595846735
WRITE_MAGIC = 0x23489321
VALID = 1
MAX_BLOCKS = 1 << 22
EMPTY = (1 << 64) - 1


class Cached(Body):
    """A volume at `origin`, but for the blocks in `held`: {number: where in
    `store`}. Both are lists of pieces."""

    def __init__(self, source, origin, store, held, block):
        super().__init__(source)
        self.origin, self.held, self.block = origin, held, block
        self.under = PieceReader(source, origin)
        self.store = PieceReader(source, store)
        self.size = self.under.size

    def _find(self, offset):
        number, within = divmod(offset, self.block)
        at = self.held.get(number)
        return (self.under, offset, self.block - within) if at is None else \
            (self.store, at + within, self.block - within)

    def place(self, offset):
        reader, at, left = self._find(offset)
        where, more = reader.place(at)
        return where, min(left, more)

    def missing(self, offset, length):
        reader, at, _ = self._find(offset)
        return reader.read_at(at, length)

    def spans(self):
        return spans(self.origin)


def _damaged():
    return Refused("the records of its cache are damaged")


def _size(pieces):
    return pieces[-1][0] + pieces[-1][2]


def _block(reader, at, xor):
    d = reader.read_at(at * BLOCK, BLOCK)
    if len(d) < BLOCK or \
            crc32c(d[4:]) ^ 0xFFFFFFFF ^ xor != struct.unpack_from("<I", d)[0]:
        raise _damaged()
    return d


def _array(reader, root, count):
    """The `count` values of an array: a tree whose leaves name the blocks
    that hold them, in order."""
    left = reader.size // BLOCK
    out, todo, last = [], [(root, 0)], -1
    while todo and len(out) < count:
        at, depth = todo.pop()
        left -= 1
        if left < 0 or depth > 12:
            raise _damaged()
        d = _block(reader, at, INDEX_XOR)
        flags, where, n, most, width = struct.unpack_from("<IQ3I", d, 4)
        if where != at or width != 8 or n > most or \
                32 + most * 16 > BLOCK or flags & 3 not in (1, 2):
            raise _damaged()
        keys = struct.unpack_from("<%dQ" % n, d, 32)
        values = struct.unpack_from("<%dQ" % n, d, 32 + most * 8)
        if flags & 1:
            todo.extend((v, depth + 1) for v in reversed(values))
            continue
        for key, v in zip(keys, values):
            left -= 1
            if key != last + 1 or left < 0:
                raise _damaged()
            last = key
            d = _block(reader, v, ARRAY_XOR)
            most, n, width, where = struct.unpack_from("<3IQ", d, 4)
            if where != v or width != 8 or n > most or 24 + most * 8 > BLOCK:
                raise _damaged()
            out.extend(struct.unpack_from("<%dQ" % n, d, 24))
    if len(out) < count:
        raise _damaged()
    return out[:count]


def cached(group, seg, length, depth):
    """Pieces of a volume behind dm-cache."""
    origin = cut(group._part(seg.get("origin"), depth), 0, length)
    name = seg.get("cache_pool")
    if name not in group.volumes:
        raise Refused("its cache is not described")
    pool = group.segments(name)[0][2]
    apart = str(pool.get("type")).split("+")[0] == "cache-pool"
    # A cache on a single volume has its records and its data in that.
    how = pool if apart else seg
    mode = how.get("cache_mode")
    try:
        if apart:
            records = group._part(pool.get("metadata"), depth)
            store = group._part(pool.get("data"), depth)
        else:
            whole = group._part(name, depth)
            numbers = [seg.get(k) for k in ("metadata_start", "metadata_len",
                                            "data_start", "data_len")]
            if not all(isinstance(n, int) and n >= 0 for n in numbers):
                raise Refused("its description does not add up")
            a, b, c, d = (n * SECTOR for n in numbers)
            records, store = cut(whole, a, b), cut(whole, c, d)
        held, block = _held(PieceReader(group.source, records), _size(store),
                            length)
    except Refused as exc:
        if mode != "writethrough":
            raise Refused("its cache %s, and can hold data that the volume "
                          "behind it does not have: %s" % (name, exc))
        group.note("It has a cache in front of it, which is not read (%s). "
                   "Everything in it was also written to the volume behind "
                   "it, and that is what is read." % exc)
        return origin
    group.note("It has a cache in front of it (%s). %d blocks of %d KB are "
               "read from there, where the newest copy of them is." % (
                   name, len(held), block // 1024))
    return [(0, Spot(Cached(group.source, origin, store, held, block)),
             length)] if held else origin


def _held(reader, room, length):
    d = reader.read_at(0, BLOCK)
    if len(d) < BLOCK or struct.unpack_from("<Q", d, 32)[0] != CACHE_MAGIC:
        raise _damaged()
    d = _block(reader, 0, SUPER_XOR)
    version = struct.unpack_from("<I", d, 40)[0]
    if version not in (1, 2):
        raise Refused("its records are of version %d" % version)
    root = struct.unpack_from("<Q", d, 192)[0]
    sectors, records, count = struct.unpack_from("<3I", d, 232)
    block = sectors * SECTOR
    if not block or records * SECTOR != BLOCK or count * block > room:
        raise _damaged()
    if count > MAX_BLOCKS:
        raise Refused("it has too many blocks")
    held = {}
    for i, value in enumerate(_array(reader, root, count) if count else ()):
        if not value & VALID:
            continue
        number = value >> 16
        if number in held or number * block >= length:
            raise _damaged()
        held[number] = i * block
    return held, block


def written(group, seg, length, depth):
    """Pieces of a volume behind dm-writecache."""
    origin = cut(group._part(seg.get("origin"), depth), 0, length)
    name = seg.get("writecache")
    try:
        store = group._part(name, depth)
        held, block = _written(PieceReader(group.source, store), length)
    except Refused as exc:
        raise Refused("what was last written to it is in its cache %s: %s" % (
            name, exc))
    group.note("It has a cache for writes in front of it (%s). %d blocks of "
               "%d bytes are read from there, since they were not yet written "
               "to the volume itself." % (name, len(held), block))
    return [(0, Spot(Cached(group.source, origin, store, held, block)),
             length)] if held else origin


def _written(reader, length):
    d = reader.read_at(0, 64)
    if len(d) < 64:
        raise _damaged()
    magic, version, block, _, count, now = struct.unpack_from("<4I2Q", d)
    if magic != WRITE_MAGIC or version != 1:
        raise _damaged()
    if block < SECTOR or block & (block - 1) or block > 1 << 16 or \
            count * (block + 16) > reader.size:
        raise _damaged()
    if count > MAX_BLOCKS:
        raise Refused("it has too many blocks")
    start = -(-(64 + count * 16) // block) * block
    table = reader.read_at(64, count * 16)
    if len(table) < count * 16 or start + count * block > reader.size:
        raise _damaged()
    held = {}
    for i, (sector, when) in enumerate(struct.iter_unpack("<2Q", table)):
        # What was not finished when the machine stopped is not counted.
        if sector == EMPTY or when >= now:
            continue
        number, odd = divmod(sector * SECTOR, block)
        if odd or number * block >= length:
            raise _damaged()
        if number not in held or held[number][0] < when:
            held[number] = when, start + i * block
    return {k: at for k, (_, at) in held.items()}, block
