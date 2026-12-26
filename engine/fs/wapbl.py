"""The journal of a NetBSD UFS volume that was not unmounted cleanly.

NetBSD ("mount -o log") writes the changed blocks of folders, inodes and maps
to the journal first, and to their places later. After a crash, or when the
disk was taken out or imaged while in use, the last changes can be in the
journal alone. NetBSD writes them to their places when it next mounts the
volume. Here the same is done in memory, and the evidence is not written to.

The layout is that of sys/sys/wapbl_replay.h. What is replayed follows
wapbl_replay_start() and wapbl_replay_process() in sys/kern/vfs_wapbl.c.
"""
import struct

VERSION = 1                             # fs_journal_version
AT_END, IN_VOLUME = 1, 2                # fs_journal_location
HEADER, INODES, REVOKED, BLOCKS = range(0x5741424C, 0x57414250)
UNIT = 512                              # what the places are counted in
MOST = 1 << 30                          # NetBSD makes 64 MB at most


class Damaged(ValueError):
    pass


class Journal(object):

    def __init__(self, source, order, place, end):
        """`place` is (version, kind, [start, count, block size, inode]) of
        the superblock; `end` is where the volume ends."""
        self.source, self.order, self.end = source, order, end
        self.valid = False
        self.records = 0
        version, kind, (start, count, block, _) = place
        self.recorded = version == VERSION and kind in (AT_END, IN_VOLUME) \
            and 512 <= block <= 65536 and not block & block - 1 \
            and 4 < count and count * block <= MOST and 0 < start < 1 << 50
        if not self.recorded:
            return
        self.at, self.block = start * block, block
        best = None
        for n in (0, 1):                # they are written in turn
            head = self._header(self.at + n * block, count * block)
            if head and (best is None or head[0] > best[0]):
                best = head
        if best:
            _, self.shift, self.head, self.tail, self.first, self.length = best
            self.stop = self.first + self.length
            self.valid = True

    def _header(self, at, size):
        raw = self.source.read_at(at, 88)
        if len(raw) < 88:
            return None
        kind, _len, _sum, generation, _a, _b, _time, _ns, _version, log, \
            shift, head, tail, first, length = struct.unpack_from(
                self.order + "IiIIiiQIIIIqqqq", raw)
        if kind != HEADER or 1 << min(log, 20) != self.block or \
                not 9 <= shift <= 16 or first < 2 * self.block or \
                length <= 0 or first + length > size or \
                first % self.block or length % self.block:
            return None
        for pos in (head, tail):
            if pos % self.block or pos and \
                    not first <= pos <= first + length:
                return None
        return generation, shift, head, tail, first, length

    def _wrap(self, pos):
        return self.first if pos < self.first or pos >= self.stop else pos

    @property
    def waiting(self):
        return self.valid and self._wrap(self.head) != self._wrap(self.tail)

    def read(self, pos, length):
        out = b""
        while length > 0:
            pos = self._wrap(pos)
            take = min(length, self.stop - pos)
            got = self.source.read_at(self.at + pos, take)
            out += got
            if len(got) < take:
                break
            length -= take
            pos += take
        return out

    def _step(self, pos, length):
        pos += length
        return pos - self.length if pos >= self.stop else pos

    def replay(self):
        """{sector of the volume: place in the journal} of what NetBSD would
        write. Damaged if a record makes no sense: NetBSD then uses none."""
        done = {}
        pos, stop = self._wrap(self.tail), self._wrap(self.head)
        left = (stop - pos) % self.length
        each = 1 << self.shift
        while left:
            raw = self.read(pos, self.block)
            if len(raw) < self.block:
                raise Damaged("The journal cannot be read.")
            kind, length, count = struct.unpack_from(self.order + "Iii", raw)
            if kind not in (INODES, REVOKED, BLOCKS) or \
                    length < self.block or length % self.block or \
                    length > left:
                raise Damaged("A record of the journal is damaged.")
            self.records += 1
            if kind != INODES:
                if not 0 <= count <= (self.block - 16) // 16:
                    raise Damaged("A record of the journal is damaged.")
                self._blocks(kind, raw, count, pos, length, each, done)
            elif length != self.block:
                raise Damaged("A record of the journal is damaged.")
            pos = self._step(pos, length)
            left -= length
        return done

    def _blocks(self, kind, raw, count, pos, length, each, done):
        data, used = self._step(pos, self.block), self.block
        for i in range(count):
            place, _, size = struct.unpack_from(
                self.order + "qii", raw, 16 + 16 * i)
            if place < 0 or size < 0 or size % each or \
                    place * UNIT + size > self.end:
                raise Damaged("A record of the journal is damaged.")
            if kind == BLOCKS:
                used += size
                if used > length:
                    raise Damaged("A record of the journal is damaged.")
            for n in range(size // UNIT):
                if kind == BLOCKS:
                    done[place + n] = data
                    data = self._step(data, UNIT)
                else:
                    done.pop(place + n, None)
