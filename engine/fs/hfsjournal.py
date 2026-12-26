"""The journal of an HFS+ volume that was not closed cleanly.

macOS writes each change to the catalog and the other system files to the
journal first, and to its place later. After a crash, or when the disk was
taken out or imaged while in use, the last changes can be in the journal alone.
macOS writes them to their places when it next mounts the volume. Here the same
is done in memory: `Overlay` lays them over the volume, and the evidence is not
written to.

What is replayed, and where it stops, follows replay_journal() in Apple's
published vfs_journal.c.
"""
import struct

MAGIC = 0x4A4E4C78                      # "JNLx"
OLD_MAGIC = 0x4A484452                  # "JHDR"
ENDIAN = 0x12345678
HEADER = 44                             # as far as its checksum goes
LIST_HEADER = 32
SKIP = (1 << 64) - 1                    # a block that is not to be written
CHECK_BLOCKS = 1                        # each block has a checksum
FIRST = 2                               # the first list of a transaction
IN_USE = b"HFSJ"                        # who mounted the volume last
MOST = 2 << 30


def checksum(data):
    """Apple's. It is of 32 bits, and not a CRC."""
    c = 0
    for b in data:
        c = (c << 8 ^ c + b) & 0xFFFFFFFF
    return c ^ 0xFFFFFFFF


def _is(data, stored):
    return checksum(data) == stored


class _Stop(Exception):
    """A list that cannot be used. `torn` if its header is as it was written,
    and starts a transaction: the one before is known to be whole then."""

    def __init__(self, torn=False):
        Exception.__init__(self)
        self.torn = torn


class Journal(object):

    def __init__(self, source, at, length, end):
        """The journal of `length` bytes at `at`, of a volume of `end`."""
        self.source, self.at, self.volume_end = source, at, end
        self.lists = self.transactions = 0
        self.damaged = False            # it stopped before its end
        self.valid = False
        raw = source.read_at(at, 512)
        if len(raw) < 48:
            return
        self.order = "<" if struct.unpack_from("<I", raw, 4)[0] == ENDIAN \
            else ">"
        (magic, endian, self.start, self.end, self.size, self.list_size,
         _sum, self.unit, _number) = struct.unpack_from(
            self.order + "IIQQQIIII", raw)
        self.valid = (
            endian == ENDIAN and magic in (MAGIC, OLD_MAGIC)
            and self.unit in (512, 1024, 2048, 4096, 8192, 16384)
            and self.unit < self.size <= min(length, MOST)
            and self.unit <= self.list_size <= 1 << 20
            and self.list_size % self.unit == 0
            and all(self.unit <= p <= self.size and not p % 512
                    for p in (self.start, self.end)))

    @property
    def waiting(self):
        return self.valid and self._wrap(self.start) != self._wrap(self.end)

    def _wrap(self, pos):
        """After the end of the journal comes what follows its header."""
        return pos - self.size + self.unit if pos >= self.size else pos

    def read(self, pos, length):
        out = b""
        while length > 0:
            take = min(length, self.size - pos)
            got = self.source.read_at(self.at + pos, take)
            out += got
            if len(got) < take:
                break
            length -= take
            pos = self._wrap(pos + take)
        return out

    def _list(self, pos):
        """(transaction number, whether it is its first list, [(sector,
        where in the journal, length)], where the next list is)."""
        raw = self.read(pos, self.list_size)
        if len(raw) < self.list_size:
            raise _Stop()
        most, count, _used, stored, flags = struct.unpack_from(
            self.order + "HHIII", raw)
        if not _is(raw[:8] + bytes(4) + raw[12:LIST_HEADER], stored):
            raise _Stop()
        if not 0 < count <= most or 16 * (count + 1) > self.list_size:
            raise _Stop()
        number, = struct.unpack_from(self.order + "I", raw, 28)
        pos = self._wrap(pos + self.list_size)
        blocks, total = [], 0
        for i in range(1, count):
            place, length, stored = struct.unpack_from(
                self.order + "QII", raw, 16 + 16 * i)
            total += length
            if not length or length % 512 or total > self.size:
                raise _Stop()
            if place != SKIP:
                if place * self.unit + length > self.volume_end:
                    raise _Stop()
                if flags & CHECK_BLOCKS and stored:
                    data = self.read(pos, length)
                    if len(data) < length or not _is(data, stored):
                        raise _Stop(bool(flags & FIRST))
                blocks.append((place * self.unit, pos, length))
            pos = self._wrap(pos + length)
        return number, bool(flags & FIRST), blocks, pos

    def replay(self):
        """{sector of the volume: place in the journal} of what macOS would
        write out. It goes past the end that the header gives, as macOS does:
        a transaction can be whole in the journal before its header says so.
        """
        done, pending = {}, []
        pos, stop = self._wrap(self.start), self._wrap(self.end)
        first, last, beyond, gone = pos, 0, False, 0
        whole = True                    # the last transaction there is
        while gone < self.size:
            if pos == stop:
                beyond = True
            try:
                number, begins, blocks, after = self._list(pos)
            except _Stop as exc:
                # macOS goes back to where the last transaction it knows of
                # began, and uses what came before.
                self.damaged = not beyond
                whole = beyond or exc.torn
                break
            if last and number not in (0, last, last + 1) or \
                    beyond and not number:
                # What is here is from the last time round.
                self.damaged = not beyond
                break
            if begins:
                self._take(done, pending)
                pending = []
            pending.append(blocks)
            last = number
            gone += (after - pos) % (self.size - self.unit)
            pos = after
            if pos == first:
                beyond = True
                break
        if whole:
            self._take(done, pending)
        return done

    def _take(self, done, pending):
        if not pending:
            return
        self.transactions += 1
        for blocks in pending:
            self.lists += 1
            for place, pos, length in blocks:
                for i in range(0, length, 512):
                    done[(place + i) // 512] = self._wrap(pos + i)


class Overlay(object):
    """A volume with the waiting changes of its journal in place."""

    def __init__(self, source, journal, sectors):
        self.source, self.journal, self.sectors = source, journal, sectors
        self.size = getattr(source, "size", None)
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)

    def read_at(self, offset, length):
        raw = self.source.read_at(offset, length)
        if not raw:
            return raw
        first, last = offset // 512, (offset + len(raw) - 1) // 512
        if last - first < len(self.sectors):
            hits = [n for n in range(first, last + 1) if n in self.sectors]
        else:
            hits = [n for n in self.sectors if first <= n <= last]
        if not hits:
            return raw
        out = bytearray(raw)
        for n in hits:
            new = self.journal.read(self.sectors[n], 512)
            at = n * 512 - offset
            lo, hi = max(0, at), min(len(out), at + 512)
            out[lo:hi] = new[lo - at:hi - at]
        return bytes(out)
