"""Where the chunks of an E01 or Ex01 image are, in the form its own tables
have it: 4 bytes a chunk in an E01 and 16 in an Ex01. An object for each would
take some 130, which for a disk of 4 TB (122 million chunks of 32 KiB) is more
memory than most computers have. The objects are made when they are asked
for."""
import array
import bisect
import struct
import sys

ENTRY = struct.Struct("<QII")           # of an Ex01 table: place, size, flags


class Chunk:
    __slots__ = ("seg", "offset", "length", "compressed")

    def __init__(self, seg, offset, length, compressed):
        self.seg = seg
        self.offset = offset
        self.length = length
        self.compressed = compressed


class Chunk2:
    __slots__ = ("seg", "offset", "size", "flags")

    def __init__(self, seg, offset, size, flags):
        self.seg = seg
        self.offset = offset
        self.size = size
        self.flags = flags


def numbers(raw):
    """The 32-bit little-endian numbers in `raw`."""
    out = array.array("I", raw[:len(raw) // 4 * 4])
    if sys.byteorder == "big":
        out.byteswap()
    return out


class _Table:
    """The chunks of one table section of an E01. Each lasts until the next
    begins, and the last until `limit`, or None when nothing says where that
    is; `nominal` is the length of one that would have none."""
    __slots__ = ("seg", "base", "entries", "limit", "nominal")

    def __init__(self, seg, base, entries, limit, nominal):
        self.seg, self.base, self.entries = seg, base, entries
        self.limit, self.nominal = limit, nominal

    def __len__(self):
        return len(self.entries)

    def _length(self, i):
        at = self.entries[i] & 0x7FFFFFFF
        if i + 1 < len(self.entries):
            return (self.entries[i + 1] & 0x7FFFFFFF) - at
        if self.limit is None:
            return self.nominal
        return self.limit - self.base - at

    def chunk(self, i):
        e = self.entries[i]
        length = self._length(i)
        return Chunk(self.seg, self.base + (e & 0x7FFFFFFF),
                     length if length > 0 else self.nominal,
                     bool(e & 0x80000000))

    def without_length(self):
        """The chunks that would end where they begin, or before."""
        places = [e & 0x7FFFFFFF for e in self.entries]
        bad = [i for i, (a, b) in enumerate(zip(places, places[1:]))
               if b <= a]
        if places and self._length(len(places) - 1) <= 0:
            bad.append(len(places) - 1)
        return bad

    def compressed(self):
        return sum(e >> 31 for e in self.entries)


class _Missing:
    """Chunks that a missing segment holds."""
    __slots__ = ("count",)

    def __init__(self, count):
        self.count = count

    def __len__(self):
        return self.count

    def chunk(self, i):
        return None

    def compressed(self):
        return 0


class Chunks:
    """The chunks of an E01, in the order of its tables. An item is a Chunk,
    or None for one that is missing."""

    def __init__(self):
        self._tables = []
        self._starts = []
        self._count = 0

    def __len__(self):
        return self._count

    def _add(self, table):
        if len(table):
            self._starts.append(self._count)
            self._tables.append(table)
            self._count += len(table)
        return table

    def table(self, seg, base, entries, limit, nominal):
        return self._add(_Table(seg, base, entries, limit, nominal))

    def missing(self, count):
        self._add(_Missing(count))

    def extend(self, other):
        for table in other._tables:
            self._add(table)

    def __getitem__(self, index):
        if index < 0:
            index += self._count
        if not 0 <= index < self._count:
            raise IndexError(index)
        k = bisect.bisect_right(self._starts, index) - 1
        return self._tables[k].chunk(index - self._starts[k])

    def compressed(self):
        return sum(t.compressed() for t in self._tables)


class Chunks2:
    """The chunks of an Ex01, whose tables say which chunk they begin with.
    Where two have the same one, the later table counts. An item is a Chunk2,
    or None for one that no table has."""

    def __init__(self):
        # Pieces that do not overlap, in order: the first chunk, the one
        # after the last, the segment, the table's entries, and the number
        # in the table of the first chunk.
        self._pieces = []
        self._starts = []

    @property
    def end(self):
        """The number after the last chunk's. A damaged table can say
        anything, and len() does not take every number."""
        return self._pieces[-1][1] if self._pieces else 0

    def __len__(self):
        return self.end

    def __bool__(self):
        return bool(self._pieces)

    def add(self, first, seg, raw):
        end = first + len(raw) // ENTRY.size
        if end == first:
            return
        lo = max(0, bisect.bisect_right(self._starts, first) - 1)
        if lo < len(self._pieces) and self._pieces[lo][1] <= first:
            lo += 1
        hi, new = lo, []
        while hi < len(self._pieces) and self._pieces[hi][0] < end:
            a, b, s, r, at = self._pieces[hi]
            if a < first:
                new.append((a, first, s, r, at))
            if b > end:
                new.append((end, b, s, r, at + end - a))
            hi += 1
        new.append((first, end, seg, raw, 0))
        new.sort(key=lambda p: p[0])
        self._pieces[lo:hi] = new
        self._starts[lo:hi] = [p[0] for p in new]

    def cut(self, total):
        """Leave out the chunks from `total` on."""
        self._pieces = [(a, min(b, total), s, r, at)
                        for a, b, s, r, at in self._pieces if a < total]
        self._starts = [p[0] for p in self._pieces]

    def absent(self):
        """How many chunks before the last one no table has."""
        return len(self) - sum(p[1] - p[0] for p in self._pieces)

    def __getitem__(self, index):
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        k = bisect.bisect_right(self._starts, index) - 1
        if k < 0 or index >= self._pieces[k][1]:
            return None
        a, _, seg, raw, at = self._pieces[k]
        return Chunk2(seg, *ENTRY.unpack_from(raw, (index - a + at)
                                              * ENTRY.size))
