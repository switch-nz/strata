"""The XFS log, replayed into memory, from the layout in the kernel's
fs/xfs/libxfs/xfs_log_format.h and the way fs/xfs/xfs_log_recover.c does it.

The log is a ring of records. Each says how far back the changes reach that
were not yet in their places when it was written, so what has to be replayed
is from there to the last whole record. Records hold pieces of transactions,
and only a transaction with its commit counts. What one changes is given as
parts of blocks, or as an inode in the byte order of the machine.

What a replay on Linux does after that, such as freeing the blocks of files
that were deleted while open, is not done here: nothing it changes is shown
as part of a file."""

import collections
import struct

from ..vhdx import crc32c

MAGIC = b"\xfe\xed\xba\xbe"
SECTOR = 512
LINUX_LE = 1
START, COMMIT, CONTINUE, WAS_CONT = 1, 2, 4, 8
BUFFER, INODE, ICREATE = 0x123C, 0x123B, 0x123F
# Work promised by one transaction and done by a later one.
INTENTS = {0x1236: "free", 0x1240: "map", 0x1242: "count", 0x1244: "move",
           0x1246: "attribute", 0x1248: "exchange"}
BUF_INODES, BUF_CANCEL = 1, 2
CORE, DDATA, DEXT, DBROOT, DEV = 1, 2, 4, 8, 0x10
ADATA, AEXT, ABROOT = 0x40, 0x80, 0x100
F2_BIGTIME = 0x8
MAX_REPLAY = 1 << 30


class Overlay(object):
    """A volume as it is once its log is replayed. The evidence is not
    written to: the sectors the log changes are kept here."""

    def __init__(self, source):
        self.source = source
        self.size = source.size
        self.bytes_per_sector = getattr(source, "bytes_per_sector", SECTOR)
        self.sectors = {}

    def read_at(self, offset, length):
        raw = self.source.read_at(offset, length)
        if not raw or not self.sectors:
            return raw
        first, last = offset // SECTOR, (offset + len(raw) - 1) // SECTOR
        if last - first < len(self.sectors):
            hits = [n for n in range(first, last + 1) if n in self.sectors]
        else:
            hits = [n for n in self.sectors if first <= n <= last]
        if not hits:
            return raw
        out = bytearray(raw)
        for n in hits:
            at = n * SECTOR - offset
            lo, hi = max(0, at), min(len(out), at + SECTOR)
            out[lo:hi] = self.sectors[n][lo - at:hi - at]
        return bytes(out)

    def touches(self, offset, length):
        """Whether the log changes anything there."""
        first, last = offset // SECTOR, (offset + length - 1) // SECTOR
        return any(n in self.sectors for n in range(first, last + 1))

    def write(self, offset, data):
        at = 0
        while at < len(data):
            n, skip = divmod(offset + at, SECTOR)
            if n not in self.sectors:
                raw = self.source.read_at(n * SECTOR, SECTOR)
                if len(raw) < SECTOR:
                    return
                self.sectors[n] = bytearray(raw)
            take = min(SECTOR - skip, len(data) - at)
            self.sectors[n][skip:skip + take] = data[at:at + take]
            at += take


class Log(object):
    def __init__(self, fs, start, sectors):
        self.fs, self.source = fs, fs.source
        self.start, self.sectors = start, sectors
        self.damaged = self.more = False

    def _read(self, sector, count):
        """Sectors of the ring, on from its start when they pass its end."""
        sector %= self.sectors
        out = b""
        while count > 0:
            n = min(count, self.sectors - sector)
            got = self.source.read_at(self.start + sector * SECTOR,
                                      n * SECTOR)
            out += got
            if len(got) < n * SECTOR:
                break
            count, sector = count - n, 0
        return out

    def _head(self, sector):
        """(cycle, data bytes, lsn, tail lsn, operations, header sectors) of
        the record that starts here, or None."""
        h = self._read(sector, 1)
        if len(h) < SECTOR or h[:4] != MAGIC:
            return None
        cycle, version, size, lsn, tail = struct.unpack_from(">IIIQQ", h, 4)
        ops, = struct.unpack_from(">I", h, 40)
        most, = struct.unpack_from(">I", h, 320)
        heads = max(1, -(-most // 32768)) if version & 2 else 1
        if lsn != cycle << 32 | sector or heads > 8 or \
                size > heads * 32768 or \
                heads - (-size // SECTOR) > self.sectors:
            return None
        return cycle, size, lsn, tail, ops, heads

    def last(self):
        """The sector of the newest record, or None. Each pass over the ring
        has a number, which is in every sector, so the newest pass ends where
        the number drops."""
        if self.sectors < 1:
            return None                 # the volume's own record is damaged

        def cycle(n):
            b = self._read(n, 1)
            if len(b) < 8:
                return None
            a, second = struct.unpack_from(">II", b)
            return second if b[:4] == MAGIC else a

        first, lo, hi = cycle(0), 0, self.sectors
        if not first:
            return None
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if cycle(mid) == first:
                lo = mid
            else:
                hi = mid
        # A record is at most 512 + 8 sectors, and up to eight can have been
        # on their way to the disk at once.
        for back in range(hi - 1, hi - 1 - min(self.sectors, 4200), -1):
            head = self._head(back % self.sectors)
            if head and head[1] and self._data(back % self.sectors, head) \
                    is not None:
                return back % self.sectors
        return None

    def _data(self, sector, head, checked=True):
        """A record's content, or None if any of it was not written. Each of
        its sectors has the number of the pass, also without its checksum."""
        cycle, size, _, _, _, heads = head
        count = -(-size // SECTOR)
        raw = self._read(sector, heads + count)
        if len(raw) < (heads + count) * SECTOR:
            return None
        saved = []
        for i in range(heads):
            saved += struct.unpack_from(
                ">64I", raw, i * SECTOR + (4 if i else 44))
        want, = struct.unpack_from("<I", raw, 32)
        body = bytearray(raw[heads * SECTOR:])
        if checked and self.fs.v5 and want:
            def crc(length):
                c = crc32c(raw[:32] + bytes(4) + raw[36:length])
                for i in range(1, -(-size // 32768)):
                    c = crc32c(raw[i * SECTOR:i * SECTOR + 260], c)
                return crc32c(bytes(body[:size]), c)
            # The header is four bytes shorter on a 32-bit machine.
            if want not in (crc(328), crc(324)):
                return None
        for i in range(count):
            n = sector + heads + i
            if struct.unpack_from(">I", body, i * SECTOR)[0] != \
                    cycle + (n >= self.sectors):
                return None
            struct.pack_into(">I", body, i * SECTOR, saved[i])
        return bytes(body[:size])

    def is_unmount(self, sector):
        head = self._head(sector)
        op = self._read(sector + head[5], 1) if head else b""
        return head is not None and head[4] == 1 and len(op) >= 12 and \
            bool(op[9] & 0x20)

    # --- transactions -----------------------------------------------------------

    def transactions(self, last):
        """The items of each committed transaction, in order: a list of
        lists of regions."""
        tail = self._head(last)[3]
        at, cycle = tail & 0xFFFFFFFF, tail >> 32
        if at >= self.sectors:
            raise ValueError("the log's start is out of range")
        pending, read = {}, 0
        while read < min(MAX_REPLAY, self.sectors * SECTOR):
            head = self._head(at)
            data = self._data(at, head) if head and head[0] == cycle else None
            if data is None:
                self.damaged = True
                return
            for tid, flags, region in self._operations(data, head[4]):
                if flags & COMMIT:
                    items = self._items(pending.pop(tid, []))
                    if items:
                        yield items
                elif flags & START:
                    pending[tid] = [region] if region else []
                elif tid in pending:
                    if flags & WAS_CONT and pending[tid]:
                        pending[tid][-1] += region
                    else:
                        pending[tid].append(region)
            if at == last:
                return
            step = head[5] - (-head[1] // SECTOR)
            read += step * SECTOR
            at += step
            if at >= self.sectors:
                at, cycle = at - self.sectors, cycle + 1
        self.damaged = True

    def history(self, last, most):
        """The same for all that is still in the ring from before, the oldest
        first. It was written to its place long ago."""
        head = self._head(last)
        end = last + head[5] - (-head[1] // SECTOR)
        at, pending, follows = end - self.sectors, {}, None
        if self.sectors * SECTOR > most:
            at, self.more = end - most // SECTOR, True
        while at < end:
            head = self._head(at % self.sectors)
            data = self._data(at % self.sectors, head, False) \
                if head and head[1] else None
            if data is None or self._other(at % self.sectors):
                at += 1
                continue
            if at != follows:
                pending = {}            # something between them is gone
            for tid, flags, region in self._operations(data, head[4]):
                if flags & COMMIT:
                    items = self._items(pending.pop(tid, []))
                    if items:
                        yield items
                elif flags & START:
                    pending[tid] = [region] if region else []
                elif tid in pending:
                    if flags & WAS_CONT and pending[tid]:
                        pending[tid][-1] += region
                    else:
                        pending[tid].append(region)
            at += head[5] - (-head[1] // SECTOR)
            follows = at

    def _other(self, sector):
        """Whether a record is of another volume that was here before."""
        return self._read(sector, 1)[304:320].hex() != self.fs.uuid

    def _operations(self, data, count):
        at = 0
        for _ in range(count):
            if at + 12 > len(data):
                self.damaged = True
                return
            tid, size, _, flags = struct.unpack_from(">IIBB", data, at)
            at += 12
            if at + size > len(data):
                self.damaged = True
                return
            yield tid, flags, data[at:at + size]
            at += size

    def _items(self, regions):
        """What follows a transaction's own header, by item. The first region
        of each says how many it has."""
        out, at = [], 1
        while at < len(regions):
            if len(regions[at]) < 4:
                self.damaged = True
                break
            n = max(1, struct.unpack_from("<H", regions[at], 2)[0])
            if at + n > len(regions):
                self.damaged = True
                break
            out.append(regions[at:at + n])
            at += n
        return out

    # --- replay -----------------------------------------------------------------

    def replay(self, last):
        """(an overlay, what was done)"""
        done = list(self.transactions(last))
        cancelled = collections.Counter()
        for items in done:
            for item in items:
                b = self._buffer(item)
                if b and b[0] & BUF_CANCEL:
                    cancelled[b[1:3]] += 1
        over = Overlay(self.source)
        waiting = collections.Counter()
        for items in done:
            inodes, ends = [], []
            for item in items:
                kind, = struct.unpack_from("<H", item[0])
                if kind == BUFFER:
                    b = self._buffer(item)
                    if b is None:
                        self.damaged = True
                    elif b[0] & BUF_CANCEL:
                        ends.append(b[1:3])
                    elif not cancelled[b[1:3]] and not b[0] & BUF_INODES:
                        self._put_buffer(over, item, b)
                elif kind == ICREATE:
                    self._make_inodes(over, item[0], cancelled)
                elif kind == INODE:
                    inodes.append(item)
                elif kind in INTENTS:
                    waiting[INTENTS[kind]] += 1
                elif kind - 1 in INTENTS:
                    waiting[INTENTS[kind - 1]] -= 1
            for item in inodes:
                self._put_inode(over, item, cancelled)
            for b in ends:
                cancelled[b] -= 1
        return over, {
            "transactions": len(done), "sectors": len(over.sectors),
            "unfinished": sum(n for n in waiting.values() if n > 0),
            "damaged": self.damaged}

    @staticmethod
    def _buffer(item):
        """(flags, disk sector, sectors, bitmap) of a changed block."""
        f = item[0]
        if len(f) < 20 or struct.unpack_from("<H", f)[0] != BUFFER:
            return None
        flags, count, sector, words = struct.unpack_from("<HHqI", f, 4)
        if sector < 0 or 20 + words * 4 > len(f):
            return None
        return flags, sector, count, int.from_bytes(
            f[20:20 + words * 4], "little")

    def _put_buffer(self, over, item, b):
        _, sector, count, bits = b
        n, parts = 0, item[1:]
        while bits and parts:
            low = (bits & -bits).bit_length() - 1
            n, bits = n + low, bits >> low
            run = (~bits & bits + 1).bit_length() - 1
            part = parts.pop(0)
            run = min(run, len(part) // 128)
            if not run or (n + run) * 128 > count * SECTOR:
                self.damaged = True
                return
            over.write(sector * SECTOR + n * 128, part[:run * 128])
            n, bits = n + run, bits >> run

    def _make_inodes(self, over, f, cancelled):
        """A new group of inodes, all of them empty."""
        if len(f) < 28:
            self.damaged = True
            return
        ag, block, count, size, length, gen = struct.unpack_from(">6I", f, 4)
        fs = self.fs
        if size != fs.inode_size or ag >= fs.agcount or \
                block + length > fs.agblocks or count > 1024 or \
                count * size > length * fs.block_size:
            self.damaged = True
            return
        first = fs._byte(ag << fs.agblklog | block)
        spans = [(at, n) for (at, n), left in cancelled.items() if left > 0]
        for i in range(count):
            at = first + i * size
            if any(s * SECTOR <= at < (s + n) * SECTOR for s, n in spans):
                continue
            raw = bytearray(size)
            raw[:2], raw[4] = b"IN", 3 if fs.v5 else 2
            struct.pack_into(">II", raw, 92, gen, 0xFFFFFFFF)
            if fs.v5:
                struct.pack_into(">Q", raw, 152, (
                    ag << fs.agblklog | block) << fs.inopblog | i)
                raw[160:176] = fs.meta_uuid
            over.write(at, raw)

    @staticmethod
    def inode_number(item):
        """The inode that an item changes, or None."""
        f = item[0]
        if len(f) < 52 or len(item) < 2 or \
                struct.unpack_from("<H", f)[0] != INODE:
            return None
        return struct.unpack_from("<Q", f, 16 if len(f) >= 56 else 12)[0]

    @staticmethod
    def has_content(item):
        """Whether it has a file's block list or what is in the inode."""
        return bool(struct.unpack_from("<I", item[0], 4)[0] & (
            DDATA | DEXT | DBROOT))

    def _put_inode(self, over, item, cancelled):
        f = item[0]
        if len(f) < 52 or len(item) < 2:
            self.damaged = True
            return
        # 32-bit machines leave out the padding before the inode's number.
        long = len(f) >= 56
        sector, count, inside = struct.unpack_from(
            "<qii", f, 40 if long else 36)
        fs = self.fs
        if cancelled[sector, count] > 0:
            return
        at = sector * SECTOR + inside
        if sector < 0 or inside < 0:
            self.damaged = True
            return
        raw = over.read_at(at, fs.inode_size)
        if len(raw) < fs.inode_size:
            return
        raw = self.merge_inode(item, raw)
        if raw is not None:
            over.write(at, raw)

    def merge_inode(self, item, raw):
        """An inode with what an item changes in it, or None."""
        f, core, fs = item[0], item[1], self.fs
        if len(core) < (176 if fs.v5 else 96):
            self.damaged = True
            return None
        fields, = struct.unpack_from("<I", f, 4)
        rdev, = struct.unpack_from("<I", f, 24 if len(f) >= 56 else 20)
        base, raw = 176 if fs.v5 else 100, bytearray(raw)
        self._core(core, raw)
        split = raw[82] * 8 or len(raw) - base
        parts = item[2:]
        for mask, start, end in (
                (fields & (DDATA | DEXT | DBROOT), base, base + split),
                (fields & (ADATA | AEXT | ABROOT), base + split, len(raw))):
            if not mask:
                continue
            if not parts:
                if raw[83 if start > base else 5] in (1, 2, 3) and \
                        struct.unpack_from("<H", f, 2)[0] > 2:
                    self.damaged = True
                continue
            part = parts.pop(0)
            if mask & (DBROOT | ABROOT):
                part = self._root(part, end - start)
            raw[start:end] = part[:end - start].ljust(end - start, b"\0") \
                if mask & (DBROOT | ABROOT) else \
                part[:end - start] + raw[start + len(part):end]
        if fields & DEV:
            struct.pack_into(">I", raw, base, rdev)
        return bytes(raw)

    def _core(self, core, raw):
        """An inode's own fields, from the machine's byte order to the
        disk's."""
        v5 = self.fs.v5
        spec = [(0, "HHBBHIIIHH"), (56, "QQIIHBBIHHI")]
        times = [32, 40, 48]
        if v5:
            spec += [(104, "QQQI"), (152, "Q")]
            times.append(144)
            flags2, = struct.unpack_from("<Q", core, 120)
            spec.append((24, "Q"))
            raw[160:176] = core[160:176]
        else:
            flags2 = 0
            raw[24:30] = core[24:30]
            spec.append((30, "H"))
        for at in times:
            spec.append((at, "Q" if flags2 & F2_BIGTIME else "II"))
        for at, fmt in spec:
            struct.pack_into(">" + fmt, raw, at,
                             *struct.unpack_from("<" + fmt, core, at))

    def _root(self, part, room):
        """The root of an extent tree, from the form it has in memory to the
        shorter one in an inode."""
        head = 72 if self.fs.v5 else 24
        if len(part) < head:
            self.damaged = True
            return b""
        level, count = struct.unpack_from(">HH", part, 4)
        had, most = (len(part) - head) // 16, (room - 4) // 16
        if count > had or count > most:
            self.damaged = True
            return b""
        keys = part[head:head + count * 8]
        to = part[head + had * 8:head + (had + count) * 8]
        return struct.pack(">HH", level, count) + \
            keys.ljust(most * 8, b"\0") + to
