"""The changes that an NTFS volume has only in its log, $LogFile.

Windows writes each change to the file table, the folders' indexes and the map
of the used clusters to the log first, and to its place later. After a power
cut, or when the disk was taken out or imaged while in use, the last changes
can be in the log alone. Windows puts them in place when it next mounts the
volume. Here the same is done in memory: `Overlay` lays them over the volume,
and the evidence is not written to.

The log is not officially documented. The layout and the meaning of the
operations follow third-party work (ntfs-3g's ntfsrecover and the descriptions
that it is built on), and were compared with what Windows itself made of the
same volume (docs/CROSSCHECK.md).

As Windows does, this goes over the log three times:

- from the last checkpoint, which has tables of the open files, of the
  clusters whose changes may not have reached the disk, and of the unfinished
  transactions, to the end of the log, to bring those tables up to date;
- from the oldest change that may not have reached the disk to the end, to
  make each change that its place does not have yet. A file record and a block
  of an index say what the last change to them was;
- backwards over what the transactions did that never finished, to undo it.

A log with a gap in that part is not used at all. A file record or an index
block for which a change makes no sense keeps the state it had until then.
"""
import bisect
import collections
import struct

from .. import logfile
from ..logfile import HEADER, PAGE, SECTOR, STANDARD, CHECKPOINT

DATA, INDEX_ROOT, INDEX_ALLOCATION = 0x80, 0x90, 0xA0
END = 0xFFFFFFFF
IN_USE = 0xFFFFFFFF             # an entry of a table that is taken

NOOP, COMPENSATION = 0x00, 0x01
DELETE_CLUSTERS, END_TOP, PREPARE, COMMIT, FORGET, OPEN = \
    0x0A, 0x18, 0x19, 0x1A, 0x1B, 0x1C
DUMPS = (0x1D, 0x1E, 0x1F, 0x20)
UPDATE_VALUE, SET_BITS, CLEAR_BITS = 0x08, 0x15, 0x16

# The operations on a file record, and on a block of an index.
ON_FILE = frozenset((0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0B, 0x0C,
                     0x0D, 0x11, 0x13, 0x21, 0x25))
ON_INDEX = frozenset((0x0E, 0x0F, 0x10, 0x12, 0x14, 0x22))
ON_CLUSTERS = frozenset((UPDATE_VALUE, SET_BITS, CLEAR_BITS))

MOST = 1 << 30                  # bytes of log
MOST_CLUSTERS = 1 << 18         # that may be changed
MOST_BYTES = 1 << 30


class NotUsable(ValueError):
    """The log cannot be used, so nothing in it is."""


class _Refused(Exception):
    """A change that does not fit what it is for."""


def _get(fmt, data, at):
    try:
        return struct.unpack_from("<" + fmt, data, at)
    except struct.error:
        raise _Refused()


class _Record:
    __slots__ = ("lsn", "previous", "undo_next", "transaction", "redo_op",
                 "undo_op", "attribute", "at", "offset", "index", "vcn",
                 "lcns", "_data", "_redo", "_undo")

    def __init__(self, raw):
        (self.lsn, self.previous, self.undo_next, _size, _seq, _client, _type,
         self.transaction, _flags) = struct.unpack_from("<QQQIHHIIH", raw)
        self._data = data = raw[HEADER:]
        if len(data) < 32:
            raise NotUsable("a log record is too short")
        (self.redo_op, self.undo_op, redo, redo_len, undo, undo_len,
         self.attribute, count, self.at, self.offset, self.index) = \
            struct.unpack_from("<11H", data)
        self.vcn, = struct.unpack_from("<Q", data, 24)
        self._redo, self._undo = (redo, redo_len), (undo, undo_len)
        if 32 + 8 * count > len(data):
            raise NotUsable("a log record is too short for its clusters")
        self.lcns = struct.unpack_from("<%dQ" % count, data, 32)

    def side(self, undo=False):
        """(operation, data, its length, that of the other side). The data is
        None where the log has only the length, which stands for zeros."""
        (at, size), (_, other) = (self._undo, self._redo) if undo else \
            (self._redo, self._undo)
        data = self._data[at:at + size]
        return (self.undo_op if undo else self.redo_op,
                data if len(data) == size else None, size, other)


# -- the log --------------------------------------------------------------------

class _Reader:
    """The records of the log that matter, by their LSN, or everything."""

    def __init__(self, read, size, everything=False):
        self.read = read
        pages = [read(i * PAGE, PAGE) for i in range(2)]
        usable = [r for r in map(logfile.parse_restart, pages)
                  if r and r["valid"]]
        if not usable:
            raise NotUsable("no restart area")
        r = max(usable, key=lambda r: r["current_lsn"])
        self.checkpoint = r.get("client_restart_lsn", 0)
        oldest = r.get("client_oldest_lsn", 0)
        self.data_off = r["page_data_offset"]
        self.size = min(size, r["log_size"])
        if r["log_page_size"] != PAGE or r["system_page_size"] != PAGE or \
                not 0x28 <= self.data_off < PAGE - HEADER \
                or self.data_off % 8 or r["record_header_length"] != HEADER \
                or not 0 < self.size <= MOST:
            raise NotUsable("a log of another form")
        self.first = PAGE * (34 if r["version"].startswith("2.") else 4)
        self.bits = 64 - r["seq_number_bits"]
        if (1 << self.bits) * 8 < self.size:
            raise NotUsable("a log of another form")
        self.records = {}
        if everything:
            oldest = 0
        elif not self.checkpoint:
            return
        stats = {"gaps": 0, "incomplete": 0}
        log = logfile._Log(r["seq_number_bits"], self.data_off, stats)
        for at in range(2 * PAGE, self.size - PAGE + 1, PAGE):
            raw = read(at, PAGE)
            if raw[:4] != b"RCRD" or len(raw) < PAGE:
                continue
            last, = struct.unpack_from("<Q", raw, 8)
            ended, = struct.unpack_from("<Q", raw, 32)
            if max(last, ended) < oldest:
                continue
            page = logfile.apply_fixups(raw)
            if page is not None:
                log.add(at, page)
        for _at, _copied, raw in log.records():
            self.records[struct.unpack_from("<Q", raw)[0]] = raw

    def after(self, lsn):
        """The LSN that the record after this one has."""
        left = HEADER + struct.unpack_from("<I", self.records[lsn], 24)[0]
        left = left + 7 & ~7
        pos = (lsn & (1 << self.bits) - 1) * 8
        turn = lsn >> self.bits
        while True:
            room = PAGE - pos % PAGE
            if left < room:
                pos += left
                if PAGE - pos % PAGE >= HEADER:
                    break
                left = 0
            else:
                left -= room
            pos = pos - pos % PAGE + PAGE
            if pos >= self.size:
                pos, turn = self.first, turn + 1
            pos += self.data_off
            if not left:
                break
        return turn << self.bits | pos // 8

    def chain(self, lsn):
        """The LSNs from this one on, as far as they follow each other."""
        while lsn in self.records:
            yield lsn
            lsn = self.after(lsn)

    def kind(self, lsn):
        return struct.unpack_from("<I", self.records[lsn], 32)[0]

    def dump(self, lsn, length):
        """The table in a record of the checkpoint."""
        if not lsn or not length:
            return b""
        if lsn not in self.records or self.kind(lsn) != STANDARD:
            raise NotUsable("a table of the checkpoint is missing")
        data = _Record(self.records[lsn]).side()[1]
        if data is None or len(data) < length:
            raise NotUsable("a table of the checkpoint is cut short")
        return data[:length]


def _entries(table):
    """(where it is in the table, the entry) of each that is in use."""
    if not table:
        return
    if len(table) < 24:
        raise NotUsable("a table of the checkpoint is cut short")
    size, count = struct.unpack_from("<HH", table)
    if size < 24 or 24 + size * count > len(table):
        raise NotUsable("a table of the checkpoint is cut short")
    for i in range(count):
        at = 24 + i * size
        if struct.unpack_from("<I", table, at)[0] == IN_USE:
            yield at, table[at:at + size]


Open = collections.namedtuple("Open", "type file")


class _Tables:
    """What was open, what may not be on the disk yet, and what was not
    finished, as the checkpoint has it and then as the log goes on."""

    def __init__(self, log):
        raw = log.records.get(log.checkpoint)
        if raw is None or log.kind(log.checkpoint) != CHECKPOINT \
                or len(raw) < HEADER + 64:
            raise NotUsable("the last checkpoint is missing")
        (major, _minor, self.start, opened, _names, dirty, busy, opened_len,
         _names_len, dirty_len, busy_len) = struct.unpack_from(
            "<IIQQQQQIIII", raw, HEADER)
        if major > 1:
            raise NotUsable("a log of another form")
        self.wide = major == 1          # XP's 32-bit tables are laid out
        self.open = {}                  # otherwise
        for at, e in _entries(log.dump(opened, opened_len)):
            self.open[at] = self._opened(e)
        self.dirty = {}                 # (attribute, VCN): [LCN, oldest LSN]
        for _at, e in _entries(log.dump(dirty, dirty_len)):
            attribute, _size, count = struct.unpack_from("<III", e, 4)
            where = 16 if self.wide else 20
            if len(e) < where + 16 + 8 * count:
                raise NotUsable("a table of the checkpoint is cut short")
            vcn, oldest = struct.unpack_from("<QQ", e, where)
            for i in range(count):
                lcn, = struct.unpack_from("<Q", e, where + 16 + 8 * i)
                self.dirty[attribute, vcn + i] = [lcn, oldest]
        self.busy = {}                  # transaction: what to undo first
        for at, e in _entries(log.dump(busy, busy_len)):
            if len(e) < 32:
                raise NotUsable("a table of the checkpoint is cut short")
            if e[4] in (1, 2):
                self.busy[at] = struct.unpack_from("<Q", e, 24)[0]

    def _opened(self, e):
        if len(e) < (40 if self.wide else 44):
            raise NotUsable("an entry of the open files is cut short")
        kind, = struct.unpack_from("<I", e, 8 if self.wide else 28)
        ref, = struct.unpack_from("<Q", e, 16 if self.wide else 8)
        return Open(kind, ref)

    def follow(self, r):
        op, data = r.side()[:2]
        if op == FORGET:
            self.busy.pop(r.transaction, None)
            return
        if op == COMMIT:
            self.busy[r.transaction] = 0
            return
        if op == OPEN:
            if data is None:
                raise NotUsable("an entry of the open files is cut short")
            new = self._opened(data)
            if self.open.get(r.attribute, new) != new:
                # The place in the table was free, so nothing of the file it
                # was for is waiting any more.
                for key in [k for k in self.dirty if k[0] == r.attribute]:
                    del self.dirty[key]
            self.open[r.attribute] = new
            return
        if op == DELETE_CLUSTERS:
            gone = sorted(struct.unpack_from("<QQ", data, i) for i in
                          range(0, len(data or b"") - 15, 16))
            for page in self.dirty.values():
                i = bisect.bisect(gone, (page[0], 1 << 64)) - 1
                if i >= 0 and page[0] < sum(gone[i]):
                    page[0] = 0
            return
        if op in DUMPS:
            return
        if r.transaction:
            self.busy[r.transaction] = r.undo_next \
                if r.undo_op == COMPENSATION or op == END_TOP else r.lsn
        if op in ON_FILE or op in ON_INDEX or op in ON_CLUSTERS or \
                op == NOOP and r.undo_op != NOOP:
            for i, lcn in enumerate(r.lcns):
                page = self.dirty.setdefault((r.attribute, r.vcn + i),
                                             [lcn, r.lsn])
                page[0] = lcn


# -- the changes ----------------------------------------------------------------

def _align8(n):
    return n + 7 & ~7


def _put(buf, fmt, at, *values):
    try:
        struct.pack_into("<" + fmt, buf, at, *values)
    except struct.error:
        raise _Refused()


def _move(buf, at, old, new, end):
    """Make room or take it away: what is at `at` + `old`, up to `end`, goes
    to `at` + `new`."""
    if not 0 <= at <= at + old <= end or end + new - old > len(buf):
        raise _Refused()
    tail = bytes(buf[at + old:end])
    buf[at + new:at + new + len(tail)] = tail


def _write(buf, at, data, size):
    if at < 0 or at + size > len(buf):
        raise _Refused()
    buf[at:at + size] = data if data is not None else bytes(size)


def highest_vcn(attr):
    """The last VCN of a non-resident attribute, from its list of runs."""
    lowest, = _get("Q", attr, 16)
    at, = _get("H", attr, 32)
    vcn = lowest
    while at < len(attr) and attr[at]:
        size, more = attr[at] & 15, attr[at] >> 4
        if not size or at + 1 + size + more > len(attr):
            raise _Refused()
        vcn += int.from_bytes(attr[at + 1:at + 1 + size], "little")
        at += 1 + size + more
    return vcn - 1 & 0xFFFFFFFFFFFFFFFF


def _attributes(buf):
    """Checks a file record: its attributes have to fill what it says is in
    use of it."""
    if buf[:4] != b"FILE":
        raise _Refused()
    at, = _get("H", buf, 20)
    used, = _get("I", buf, 24)
    if used > len(buf) or at < 42:
        raise _Refused()
    while True:
        kind, = _get("I", buf, at)
        if kind == END:
            if at + 4 > used:
                raise _Refused()
            return
        size, = _get("I", buf, at + 4)
        if size < 24 or size % 8 or at + size > used:
            raise _Refused()
        at += size


def _entries_fit(buf):
    """The same for a block of an index."""
    if buf[:4] != b"INDX":
        raise _Refused()
    first, used, room = _get("III", buf, 24)
    at, end = 24 + first, 24 + used
    if used > room or 24 + room > len(buf):
        raise _Refused()
    while True:
        size, _key, flags = _get("HHH", buf, at + 8)
        if size < 16 or size % 8 or at + size > end:
            raise _Refused()
        if flags & 2:
            return
        at += size


def change_file(buf, r, undo=False):
    """Make one change to a file record."""
    op, data, size, other = r.side(undo)
    if op == 0x02:                          # a new record
        _write(buf, r.at + r.offset, data, size)
        return
    if op == 0x25:                          # the unused end becomes zeros
        _write(buf, r.at + r.offset, None, size)
        return
    if op == 0x03:                          # not in use any more
        flags, = _get("H", buf, 22)
        _put(buf, "H", 22, flags & ~1)
        # The next file to have the record gets another number; never 0.
        _put(buf, "H", 16, _get("H", buf, 16)[0] + 1 & 0xFFFF or 1)
        return
    used, = _get("I", buf, 24)
    at = r.at + r.offset
    if not 42 <= r.at <= at <= used <= len(buf):
        raise _Refused()
    if op == 0x04:                          # all from here to the end
        _write(buf, at, data, size)
        _put(buf, "I", 24, at + size)
        return
    if op == 0x05:                          # a new attribute
        if data is None or size < 24:
            raise _Refused()
        length, = _get("I", data, 4)
        if length < size or length % 8:
            raise _Refused()
        _move(buf, r.at, 0, length, used)
        _write(buf, r.at, data + bytes(length - size), length)
        _put(buf, "I", 24, used + length)
        number, = _get("H", data, 14)
        following, = _get("H", buf, 40)
        if number >= following:
            _put(buf, "H", 40, number + 1 & 0xFFFF)
        if not data[8] and data[22] & 1:    # indexed: a name
            _put(buf, "H", 18, _get("H", buf, 18)[0] + 1 & 0xFFFF)
        return
    kind, length = _get("II", buf, r.at)
    if kind == END or length < 24 or r.at + length > used:
        raise _Refused()
    if op == 0x06:                          # take an attribute away
        if not buf[r.at + 8] and buf[r.at + 22] & 1:
            _put(buf, "H", 18, _get("H", buf, 18)[0] - 1 & 0xFFFF)
        _move(buf, r.at, length, 0, used)
        _put(buf, "I", 24, used - length)
        return
    resident = not buf[r.at + 8]
    if op == 0x07:                          # the content
        if size != other:
            if not resident:
                raise _Refused()
            new = _align8(r.offset + size)
            value = r.offset + size - _get("H", buf, r.at + 20)[0]
            if value < 0:
                raise _Refused()
            _move(buf, r.at, length, new, used)
            if new > length:
                buf[r.at + length:r.at + new] = bytes(new - length)
            _put(buf, "I", 24, used + new - length)
            _put(buf, "I", r.at + 4, new)
            _put(buf, "I", r.at + 16, value)
        elif r.offset + size > length:
            raise _Refused()
        _write(buf, at, data, size)
        return
    if op == 0x09:                          # the list of runs
        if resident or data is None:
            raise _Refused()
        new = _align8(r.offset + size)
        _move(buf, r.at, length, new, used)
        _write(buf, at, data + bytes(new - r.offset - size), new - r.offset)
        _put(buf, "I", 24, used + new - length)
        _put(buf, "I", r.at + 4, new)
        _put(buf, "Q", r.at + 24, highest_vcn(buf[r.at:r.at + new]))
        return
    if op == 0x0B:                          # sizes
        if resident or data is None or size < 24 or length < 64:
            raise _Refused()
        allocated, valid, real = _get("QQQ", data, 0)
        _put(buf, "QQQ", r.at + 40, allocated, real, valid)
        if size >= 32 and _get("H", buf, r.at + 12)[0] & 0x8001:
            _put(buf, "Q", r.at + 64, _get("Q", data, 24)[0])
        return
    # What is left is about the index that a small folder has in its record.
    if kind != INDEX_ROOT or not resident:
        raise _Refused()
    header = r.at + _get("H", buf, r.at + 20)[0] + 16
    if op in (0x0C, 0x0D):
        if op == 0x0C:
            if data is None or size < 16 or _get("H", data, 8)[0] != size:
                raise _Refused()
            by = size
            _move(buf, at, 0, by, used)
            _write(buf, at, data, by)
        else:
            by = -_get("H", buf, at + 8)[0]
            if by > -16 or at - by > r.at + length:
                raise _Refused()
            _move(buf, at, -by, 0, used)
        _put(buf, "I", 24, used + by)
        _put(buf, "I", r.at + 4, length + by)
        _put(buf, "I", r.at + 16, _get("I", buf, r.at + 16)[0] + by)
        has, room = _get("II", buf, header + 4)
        _put(buf, "II", header + 4, has + by, room + by)
        return
    _change_entry(buf, at, r.at + length, op, data, size)


def change_index(buf, r, undo=False):
    """Make one change to a block of an index."""
    op, data, size, _other = r.side(undo)
    at = r.at + r.offset
    first, used, room = _get("III", buf, 24)
    end = 24 + used
    if used > room or 24 + room > len(buf) or not 24 + first <= at < end:
        raise _Refused()
    if op == 0x0E:
        if data is None or size < 16 or _get("H", data, 8)[0] != size \
                or used + size > room:
            raise _Refused()
        _move(buf, at, 0, size, end)
        _write(buf, at, data, size)
        _put(buf, "I", 28, used + size)
    elif op == 0x0F:
        size, = _get("H", buf, at + 8)
        if size < 16 or at + size > end:
            raise _Refused()
        _move(buf, at, size, 0, end)
        _put(buf, "I", 28, used - size)
    elif op == 0x10:
        if data is None or at + size > 24 + room:
            raise _Refused()
        _write(buf, at, data, size)
        _put(buf, "I", 28, at + size - 24)
    else:
        _change_entry(buf, at, end, op, data, size)


def _change_entry(buf, at, end, op, data, size):
    """Change an index entry in its place."""
    length, = _get("H", buf, at + 8)
    if length < 16 or at + length > end or data is None:
        raise _Refused()
    if op in (0x11, 0x12):                  # the block below it
        if size != 8 or length < 24:
            raise _Refused()
        _write(buf, at + length - 8, data, 8)
    elif op in (0x13, 0x14):                # the times and sizes of a file
        if size != 56 or length < 82:
            raise _Refused()
        _write(buf, at + 24, data, 56)
    elif op in (0x21, 0x22):                # the value, where it is no name
        where, = _get("H", buf, at)
        if where < 16 or where + size > length:
            raise _Refused()
        _write(buf, at + where, data, size)
    else:
        raise _Refused()


class _Volume:
    """The clusters that the changes are for, as they become."""

    def __init__(self, source, cluster, count, record, index):
        self.source, self.cluster, self.count = source, cluster, count
        self.record, self.index = record, index
        self.changed = {}               # LCN: bytearray

    def _cluster(self, lcn):
        if not 0 < lcn < self.count and not (lcn == 0 and self.count):
            raise _Refused()
        got = self.changed.get(lcn)
        if got is None:
            got = self.source.read_at(lcn * self.cluster, self.cluster)
            if len(got) < self.cluster:
                raise _Refused()
        return got

    def read(self, lcns, at, size):
        first, last = at // self.cluster, (at + size - 1) // self.cluster
        if last >= len(lcns):
            raise _Refused()
        raw = b"".join(bytes(self._cluster(n)) for n in lcns[first:last + 1])
        at -= first * self.cluster
        return raw[at:at + size]

    def write(self, lcns, at, data):
        done = 0
        while done < len(data):
            n, inside = divmod(at + done, self.cluster)
            lcn = lcns[n]
            part = data[done:done + self.cluster - inside]
            have = self.changed.get(lcn)
            if have is None:
                if len(self.changed) >= min(
                        MOST_CLUSTERS, MOST_BYTES // self.cluster):
                    raise NotUsable("too many clusters are changed")
                have = self.changed[lcn] = bytearray(self._cluster(lcn))
            have[inside:inside + len(part)] = part
            done += len(part)


def _protect(buf):
    """A record as it is on the disk, with the check in each sector."""
    at, count = _get("HH", buf, 4)
    if at < 8 or count - 1 != len(buf) // SECTOR or at + 2 * count > 510:
        raise _Refused()
    out = bytearray(buf)
    mark = buf[at:at + 2]
    for i in range(1, count):
        end = i * SECTOR
        out[at + 2 * i:at + 2 * i + 2] = buf[end - 2:end]
        out[end - 2:end] = mark
    return bytes(out)


class Replay:
    """What Windows would make of the volume. `clusters` has the content of
    those that change; the rest says what was done."""

    def __init__(self, read, size, source, cluster, count, record, index):
        """The log is read with `read`(offset, length)."""
        self.volume = _Volume(source, cluster, count, record, index)
        self.redone = self.undone = 0       # changes
        self.newer = set()                  # changed after the log's end
        self.refused = set()                # could not be changed further
        self.cut = False                    # the log goes on after a gap
        # Small files whose content the log only has the length of: records.
        self.blank = []
        self._no_content = set()
        log = _Reader(read, size)
        if not log.checkpoint:
            return
        self.tables = tables = _Tables(log)
        chain = list(log.chain(tables.start or log.checkpoint))
        if not chain or chain[-1] < log.checkpoint:
            raise NotUsable("the log has a gap after its last checkpoint")
        self.last = chain[-1]
        self.cut = max(log.records) > self.last
        records = [_Record(log.records[n]) for n in chain
                   if log.kind(n) == STANDARD]
        before = dict(tables.open)
        for r in records:
            tables.follow(r)
        waiting = [p[1] for p in tables.dirty.values() if p[1]]
        first = min(waiting) if waiting else self.last
        if first < chain[0]:
            older = []
            for n in log.chain(first):
                if n >= chain[0]:
                    break
                older.append(n)
            if not older or log.after(older[-1]) != chain[0]:
                raise NotUsable("the log has a gap before its last "
                                "checkpoint")
            records[:0] = [_Record(log.records[n]) for n in older
                           if log.kind(n) == STANDARD]
        self.open = before
        for r in records:
            if r.redo_op == OPEN:
                self.open[r.attribute] = tables._opened(r.side()[1] or b"")
            elif r.lsn >= first and self._change(r):
                self.redone += 1
        self._undo(log)
        for place in sorted(self._no_content):
            self._is_blank(place)

    @property
    def clusters(self):
        return self.volume.changed

    def _is_blank(self, place):
        size, cluster = self.volume.record, self.volume.cluster
        first, inside = divmod(place, cluster)
        lcns = range(first, first + (inside + size - 1) // cluster + 1)
        try:
            buf = logfile.apply_fixups(self.volume.read(lcns, inside, size))
            if buf is None or not buf[22] & 1:
                return
            _attributes(buf)
            at, = _get("H", buf, 20)
            while _get("I", buf, at)[0] != END:
                kind, length = _get("II", buf, at)
                if kind == DATA and not buf[at + 8]:
                    value, where = _get("IH", buf, at + 16)
                    if value and not any(buf[at + where:at + where + value]):
                        self.blank.append(_get("I", buf, 44)[0])
                        return
                at += length
        except _Refused:
            pass

    def _undo(self, log):
        todo = {t: n for t, n in self.tables.busy.items() if n}
        while todo:
            # The newest first, whichever transaction it is of.
            t = max(todo, key=lambda t: todo[t])
            lsn = todo.pop(t)
            if lsn not in log.records or log.kind(lsn) != STANDARD:
                raise NotUsable("a change that has to be undone is missing")
            r = _Record(log.records[lsn])
            if r.undo_op == COMPENSATION:
                then = r.undo_next
            else:
                if self._change(r, True):
                    self.undone += 1
                then = r.undo_next
            if then >= lsn:
                raise NotUsable("the changes to undo go round in a circle")
            if then:
                todo[t] = then

    def _change(self, r, undo=False):
        """Make a change, or undo it. True if something was changed."""
        op = r.undo_op if undo else r.redo_op
        if not r.lcns or op == NOOP:
            return False
        lcns = []
        for i, lcn in enumerate(r.lcns):
            page = self.tables.dirty.get((r.attribute, r.vcn + i))
            if page is None:
                if not undo:
                    return False            # all of it is on the disk
                page = lcn, 0
            if not page[0]:
                return False                # those clusters were given up
            if not undo and r.lsn < page[1]:
                return False
            lcns.append(page[0])
        kind = self.open.get(r.attribute)
        if op in ON_FILE:
            return self._protected(r, undo, lcns, self.volume.record,
                                   change_file, _attributes)
        if op in ON_INDEX or op == UPDATE_VALUE and kind and \
                kind.type == INDEX_ALLOCATION:
            return self._protected(r, undo, lcns, self.volume.index,
                                   change_index, _entries_fit)
        if op in ON_CLUSTERS:
            return self._raw(r, undo, lcns)
        self.refused.add(lcns[0] * self.volume.cluster + r.index * SECTOR)
        return False

    def _raw(self, r, undo, lcns):
        op, data, size, _other = r.side(undo)
        at = r.index * SECTOR + r.at
        place = lcns[0] * self.volume.cluster + at
        try:
            if op == UPDATE_VALUE:
                at += r.offset
                old = self.volume.read(lcns, at, size) if size else b""
                new = data if data is not None else bytes(size)
            else:
                first, count = _get("II", data or b"", 0)
                if not count:
                    return False
                at += first // 8
                old = self.volume.read(
                    lcns, at, (first % 8 + count + 7) // 8)
                bits = (1 << count) - 1 << first % 8
                have = int.from_bytes(old, "little")
                have = have | bits if op == SET_BITS else have & ~bits
                new = have.to_bytes(len(old), "little")
            if new == old:
                return False
            self.volume.write(lcns, at, new)
        except _Refused:
            self.refused.add(place)
            return False
        return True

    def _protected(self, r, undo, lcns, size, change, check):
        at = r.index * SECTOR
        place = lcns[0] * self.volume.cluster + at
        if place in self.refused:
            return False
        op, data, length, _other = r.side(undo)
        try:
            raw = self.volume.read(lcns, at, size)
            magic = b"FILE" if change is change_file else b"INDX"
            buf = logfile.apply_fixups(raw) if raw[:4] == magic else None
            fresh = data is not None and data[:4] == magic and \
                not r.at + r.offset
            if buf is None:
                if undo and op == 0x03:
                    return False            # it was never made
                if not fresh:
                    raise _Refused()
                buf = bytes(size)
            elif not undo:
                has, = struct.unpack_from("<Q", buf, 8)
                if has > self.last:
                    self.newer.add(place)
                if has >= r.lsn:
                    return False
            buf = bytearray(buf)
            if op == UPDATE_VALUE:
                _write(buf, r.at + r.offset, data, length)
            else:
                change(buf, r, undo)
                if data is None and op == 0x07 and size and \
                        _get("I", buf, r.at)[0] == DATA:
                    self._no_content.add(place)
            check(buf)
            if not undo and op not in (0x13, 0x14):
                # Windows leaves it for new times and sizes in an index.
                _put(buf, "Q", 8, r.lsn)
            self.volume.write(lcns, at, _protect(buf))
        except _Refused:
            self.refused.add(place)
            return False
        return True


class Overlay:
    """A volume with the changes of its log in place."""

    def __init__(self, source, cluster, clusters):
        self.source, self.cluster, self.clusters = source, cluster, clusters
        self.size = getattr(source, "size", None)
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)

    def read_at(self, offset, length):
        raw = self.source.read_at(offset, length)
        if not raw:
            return raw
        size = self.cluster
        first, last = offset // size, (offset + len(raw) - 1) // size
        if last - first < len(self.clusters):
            hits = [n for n in range(first, last + 1) if n in self.clusters]
        else:
            hits = [n for n in self.clusters if first <= n <= last]
        if not hits:
            return raw
        out = bytearray(raw)
        for n in hits:
            at = n * size - offset
            lo, hi = max(0, at), min(len(out), at + size)
            out[lo:hi] = self.clusters[n][lo - at:hi - at]
        return bytes(out)
