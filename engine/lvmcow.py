"""Where the bytes of LVM2 snapshots and thin volumes are.

Both are kept by the kernel's device mapper in records of its own, inside the
volumes LVM makes for the purpose:

- A snapshot's store starts with a header chunk. After it, areas of exception
  records, each one chunk, say which chunk of the origin was saved where in the
  store before it was changed. All else is still as the origin has it.
- A thin pool's metadata volume holds a tree of trees: for each thin volume,
  which block of the pool's data volume each of its blocks is in. A block that
  was never written is in none, and reads as zeros.

Everything is returned as pieces, as engine/lvm.py describes them; a piece
that is stored nowhere has None for its position."""

import struct

from .lvm import MAX_PIECES, Refused, cut, joined
from .vhdx import crc32c

SECTOR = 512
SNAP_MAGIC = 0x70416E53                         # "SnAp"

THIN_BLOCK = 4096
THIN_MAGIC = 27022010
SUPER_XOR, NODE_XOR = 160774, 121107
INTERNAL, LEAF = 1, 2
MAX_DEPTH = 12


def snapshot(store, store_pieces, origin):
    """Pieces of a snapshot whose store is read by `store` and lies at
    `store_pieces`, of a volume lying at `origin`."""
    head = store.read_at(0, 16)
    if len(head) < 16:
        raise Refused("its store cannot be read")
    magic, valid, version, sectors = struct.unpack("<4I", head)
    if magic != SNAP_MAGIC or version != 1 or not sectors or \
            sectors & (sectors - 1) or sectors > 1 << 20:
        raise Refused("its store does not start as a snapshot's does")
    if not valid:
        raise Refused("Linux marked it as no longer valid, which it does when "
                      "the store fills up")
    chunk = sectors * SECTOR
    size = origin[-1][0] + origin[-1][2]
    each = chunk // 16
    saved = {}
    area = 0
    while True:
        at = (1 + area * (each + 1)) * chunk
        records = store.read_at(at, chunk)
        if len(records) < chunk:
            break                               # the store is full to its end
        done = False
        for old, new in struct.iter_unpack("<2Q", records):
            if not new:
                done = True
                break
            if old in saved or old * chunk >= size or \
                    (new + 1) * chunk > store.size:
                raise Refused("the records in its store do not add up")
            saved[old] = new
        if done:
            break
        area += 1
        if len(saved) > MAX_PIECES:
            raise Refused("it is in too many pieces")
    out, at = [], 0
    for old in sorted(saved):
        start = old * chunk
        if start > at:
            out.extend(_shift(cut(origin, at, start - at), at))
        n = min(chunk, size - start)
        out.extend(_shift(cut(store_pieces, saved[old] * chunk, n), start))
        at = start + n
    if at < size:
        out.extend(_shift(cut(origin, at, size - at), at))
    return joined(out)


def _shift(pieces, by):
    return [(a + by, b, n) for a, b, n in pieces]


class ThinPool:
    """The metadata of a thin pool, over a reader of its metadata volume."""

    def __init__(self, metadata, data_pieces):
        self.metadata = metadata
        self.data = data_pieces
        self.data_size = data_pieces[-1][0] + data_pieces[-1][2]
        d = metadata.read_at(0, THIN_BLOCK)
        if len(d) < THIN_BLOCK or \
                struct.unpack_from("<Q", d, 32)[0] != THIN_MAGIC:
            raise Refused("its thin pool's metadata does not start as such "
                          "metadata does")
        self._check(d, SUPER_XOR)
        self.transaction = struct.unpack_from("<Q", d, 48)[0]
        root = struct.unpack_from("<Q", d, 320)[0]
        sectors, block = struct.unpack_from("<2I", d, 336)
        self.block = sectors * SECTOR
        if not sectors or block * SECTOR != THIN_BLOCK:
            raise Refused("its thin pool's metadata is damaged")
        self.devices = {k: v for k, v in self._walk(root)}

    @staticmethod
    def _check(d, xor):
        if crc32c(d[4:]) ^ 0xFFFFFFFF ^ xor != struct.unpack_from("<I", d)[0]:
            raise Refused("a checksum in its thin pool's metadata does not "
                          "match")

    def _walk(self, root):
        """(key, value) of a tree, in order of the keys."""
        # Each block of the metadata is read once at most.
        left = self.metadata.size // THIN_BLOCK
        todo, last = [(root, 0)], -1
        while todo:
            at, depth = todo.pop()
            left -= 1
            if left < 0 or depth > MAX_DEPTH:
                raise Refused("its thin pool's metadata refers to itself")
            d = self.metadata.read_at(at * THIN_BLOCK, THIN_BLOCK)
            if len(d) < THIN_BLOCK:
                raise Refused("its thin pool's metadata is cut short")
            self._check(d, NODE_XOR)
            flags, where, count, most, width = struct.unpack_from("<IQ3I", d,
                                                                  4)
            if where != at or width != 8 or count > most or \
                    32 + most * 16 > THIN_BLOCK or \
                    flags & 3 not in (INTERNAL, LEAF):
                raise Refused("its thin pool's metadata is damaged")
            keys = struct.unpack_from("<%dQ" % count, d, 32)
            values = struct.unpack_from("<%dQ" % count, d, 32 + most * 8)
            if flags & INTERNAL:
                todo.extend((v, depth + 1) for v in reversed(values))
                continue
            for k, v in zip(keys, values):
                if k <= last:
                    raise Refused("its thin pool's metadata is damaged")
                last = k
                yield k, v

    def pieces(self, device, size, under=None):
        """Pieces of the thin volume `device`, `size` bytes long. Blocks that
        were never written are as in `under`, the pieces of the volume it was
        made over, if there is one."""
        root = self.devices.get(device)
        if root is None:
            raise Refused("its thin pool has no record of it")
        out, at = [], 0
        for virtual, value in self._walk(root):
            start = virtual * self.block
            if start >= size:
                break
            # The low 24 bits are when it was written, counted in snapshots.
            place = (value >> 24) * self.block
            n = min(self.block, size - start)
            if place + n > self.data_size:
                raise Refused("a block of it lies past the end of its pool")
            if start > at:
                self._gap(out, at, start, under)
            for p in _shift(cut(self.data, place, n), start):
                _add(out, p)
            at = start + n
        if at < size:
            self._gap(out, at, size, under)
        return out

    @staticmethod
    def _gap(out, at, end, under):
        if under is not None:
            have = under[-1][0] + under[-1][2]
            if at < have:
                n = min(end, have) - at
                for p in _shift(cut(under, at, n), at):
                    _add(out, p)
                at += n
        if at < end:
            _add(out, (at, None, end - at))


def _add(out, piece):
    a, b, n = piece
    if out:
        a0, b0, n0 = out[-1]
        if (b is None and b0 is None) or (
                b is not None and b0 is not None and b0 + n0 == b):
            out[-1] = (a0, b0, n0 + n)
            return
    if len(out) >= MAX_PIECES:
        raise Refused("it is in too many pieces")
    out.append(piece)
