"""The log of a ZFS dataset (the "intent log", ZIL), replayed into memory,
from the layout in OpenZFS's include/sys/zil.h and what module/zfs/zil.c and
zfs_replay.c do with it.

A pool writes its changes together every few seconds. What a program asks to
be made safe before that goes to the log first, so after a loss of power the
log has the last things that were done. Each record says what was done: a
file made, written into, renamed, deleted. Linux does them again when it
imports the pool, and so does this, over what the pool has, without writing
anything.

The log does not say when a file was written, and has its permissions as they
were asked for, before the program's umask was taken off."""

import bisect
import copy
import struct

from .zpool import SELF_CHECKED, Pointer, Unreadable, fletcher4

HEAD = 184                      # of a block, before its first record
CONTENT = 192                   # where it is in a record of a write
RECORD = struct.Struct("<4Q")   # type, length, transaction, number
MAX_BLOCKS, MAX_RECORDS = 1 << 18, 1 << 20
END = 1 << 63
CREATED = 1                     # in the mask of the attributes few have
IN_LOG = -2                     # where something is gone from: see Dataset
WRITE, CLONE = 9, 24
ATTRIBUTES = "its extended attributes were changed"
WRITTEN, NAMES = "it was written to", "names in it were changed"
# What an attribute record sets has other numbers on each system.
LINUX = {"MODE": 1, "UID": 2, "GID": 4, "SIZE": 8, "ATIME": 16, "MTIME": 32,
         "MORE": 1 << 31}
FREEBSD = {"MODE": 2, "UID": 4, "GID": 8, "SIZE": 0x80, "ATIME": 0x100,
           "MTIME": 0x200, "MORE": 0x10000}


def blocks(pool, objects):
    """(pointer, content, bytes used) of each block of a log, in order. It
    ends at the first that is not whole, as the last one written does."""
    bp, last = objects.log, None
    claimed, most = objects.log_claimed, objects.log_blocks
    for _ in range(MAX_BLOCKS):
        if bp.hole or bp.embedded or bp.checksum != 9 or bp.big or \
                claimed and bp.sum[3] > most or last is not None and (
                    bp.sum[:3] != last[:3] or bp.sum[3] != last[3] + 1):
            return
        got, there = None, False
        for raw in pool.forms(bp):
            got, there = _whole(bp, raw), True
            if got is not None:
                break
        if got is None:
            # Its place can be on a device that is not among the images.
            objects.log_away = not there
            return
        raw, used = got
        yield bp, raw, used
        last, bp = bp.sum, Pointer(raw[8:136], objects.key)


def _whole(bp, raw):
    if len(raw) < HEAD or \
            struct.unpack_from("<Q", raw, 144)[0] != SELF_CHECKED:
        return None
    used, = struct.unpack_from("<Q", raw, 136)
    size = -(-used // 4096) * 4096
    if used < HEAD or size > len(raw):
        return None
    body = raw[:152] + struct.pack("<4Q", *bp.sum) + raw[184:size]
    want, is_ = fletcher4(body), struct.unpack_from("<4Q", raw, 152)
    if bp.encrypted:        # half of it is the signature made with the key
        want, is_ = (want[0] ^ want[2], want[1] ^ want[3]), is_[:2]
    return (raw, used) if want == is_ else None


def records(pool, objects):
    """(pointer to the block, place in it, type, length) of each record that
    is not in the pool yet. This much can be read without a key."""
    first = objects.log_claimed or pool.txg + 1
    for bp, raw, used in blocks(pool, objects):
        at = HEAD
        while at + 32 <= used:
            kind, size, txg, number = RECORD.unpack_from(raw, at)
            if size < 32 or size > used - at:
                return
            if objects.log_claimed and objects.log_flags & 2 and \
                    number > objects.log_records:
                return
            if txg >= first and number > objects.log_done:
                yield bp, at, kind & (1 << 63) - 1, size
            at += size


class Body(object):
    """The content of a file as the log leaves it: that of the pool, with
    parts laid over it."""

    def __init__(self, log, base):
        self.log, self.base = log, base
        self.block = base.block if base is not None else 0
        self.starts, self.parts = [], []    # (end, source, place in it)

    def put(self, start, end, source=None, at=0):
        """Zeros, where there is no source."""
        if start >= end:
            return
        starts, parts = self.starts, self.parts
        i = bisect.bisect_left(starts, start)
        if i and parts[i - 1][0] > start:
            i -= 1
        j, new = i, []
        while j < len(starts) and starts[j] < end:
            s, (e, src, p) = starts[j], parts[j]
            if s < start:
                new.append((s, (start, src, p)))
            if e > end:
                new.append((end, (e, src, p + end - s)))
            j += 1
        new.append((start, (end, source, at)))
        new.sort(key=lambda x: x[0])
        starts[i:j] = [s for s, _ in new]
        parts[i:j] = [p for _, p in new]

    def read(self, off, length, pool):
        out, end = [], off + length
        i = bisect.bisect_right(self.starts, off) - 1
        if i < 0 or self.parts[i][0] <= off:
            i += 1
        while off < end:
            start = self.starts[i] if i < len(self.starts) else END
            if start > off:
                n = min(end, start) - off
                out.append(bytes(n) if self.base is None else
                           pool.content(self.base, off, n))
            else:
                stop, source, at = self.parts[i]
                n = min(end, stop) - off
                at += off - start
                out.append(bytes(n) if source is None else
                           self.log.content(source)[at:at + n].ljust(
                               n, b"\0"))
                i += 1
            off += n
        return b"".join(out)

    def from_log(self):
        return sum(end - start for start, (end, source, _) in zip(
            self.starts, self.parts) if source is not None)


class Change(object):
    """What the log says of one file."""

    def __init__(self, ino=None):
        self.new = ino is None
        self.attrs, self.xattrs, self.body = {}, {}, None
        self.said = []                  # what was done to it
        self.links = ino.links if ino else 0
        self.size = ino.size if ino else 0
        self.parent = ino.parent if ino else 0
        self.mode = ino.mode if ino else 0
        self.generation = ino.generation if ino else 0
        self.holds = bool(ino and ino.flags & 1)    # extended attributes

    def say(self, what):
        if what not in self.said:
            self.said.append(what)

    def set(self, name, value):
        self.attrs[name] = value if isinstance(value, bytes) else \
            struct.pack("<Q", value)

    def frozen(self):
        """As it is now, whatever happens to it later."""
        c = copy.copy(self)
        c.attrs, c.xattrs = dict(self.attrs), dict(self.xattrs)
        if self.body is not None:
            c.body = copy.copy(self.body)
            c.body.starts = list(self.body.starts)
            c.body.parts = list(self.body.parts)
        return c


class Frozen(object):
    """The part of a log that a file deleted in it is seen with."""

    def __init__(self, number, change):
        self.files, self.names = {number: change}, {}


class Log(object):
    def __init__(self, fs, d):
        self.fs, self.d, self.pool = fs, d, fs.pool
        self.files, self.names = {}, {}
        self.removed = []       # [(object, name, folder, its generation,
        self.count = self.astray = 0                            # change)]
        self.problem = None
        self._kept, self._system, self._tables = [], None, {}
        todo = []
        for bp, at, kind, size in records(self.pool, d.objects):
            if len(todo) >= MAX_RECORDS:
                self.problem = "it is too long"
                break
            todo.append((bp, at, kind, size))
        if not todo:
            return
        self._system = self._which(todo)
        for bp, at, kind, size in todo:
            try:
                self._do(kind, self.content(("log", bp))[at:at + size], bp,
                         at)
                self.count += 1
            except Unsupported as exc:
                self.problem = str(exc)
                break
            except (ValueError, KeyError, struct.error, IndexError):
                self.astray += 1
        for c in self.files.values():
            c.set("LINKS", max(0, c.links))
            c.set("SIZE", c.size)
            c.set("PARENT", c.parent)
        self._tables.clear()

    # --- what was written ---------------------------------------------------------

    def content(self, source):
        """A block of the log, or one that it points to."""
        kind, bp = source
        for i, (raw, got) in enumerate(self._kept):
            if raw == bp.raw:
                if i:
                    self._kept.insert(0, self._kept.pop(i))
                return got
        if kind == "log":
            got = next((x for x in (_whole(bp, raw) for raw in
                                    self.pool.forms(bp)) if x), None)
            if got is None:
                raise Unreadable("A block of the ZFS log cannot be read.")
            got = got[0] if bp.key is None or not bp.encrypted else \
                bp.key.decrypt_log(bp, *got)
        else:
            got = self.pool.data(bp)
        self._kept.insert(0, (bp.raw, got))
        del self._kept[4:]
        return got

    def _which(self, todo):
        """The system that wrote it, by what only one of them ever sets."""
        masks = 0
        for bp, at, kind, _ in todo:
            if kind == 11:
                try:
                    mask, = struct.unpack_from(
                        "<Q", self.content(("log", bp)), at + 40)
                except (ValueError, struct.error):
                    continue
                if mask & 0x41:         # the time of the change: only Linux
                    return LINUX
                masks |= mask
        return FREEBSD if masks & 0x382 else LINUX

    # --- the state so far -----------------------------------------------------------

    def _file(self, number):
        c = self.files.get(number)
        if c is None:
            ino = self.fs._inode(self.d, number)
            if ino is None:
                raise ValueError("no such file")
            c = self.files[number] = Change(ino)
        return c

    def _body(self, number):
        c = self._file(number)
        if c.body is None:
            c.body = Body(self, None if c.new else self.pool.object(
                self.d.objects, number))
        return c, c.body

    def _look(self, folder, name):
        """(the name as it is there, object) of an entry of a folder."""
        there, c = self.names.get(folder, {}), self.files.get(folder)
        old = self._table(folder) if c is None or not c.new else {}
        if name not in there and name not in old and self.d.folds:
            # Upper and lower case are the same in this dataset.
            low = name.decode("utf-8", "replace").lower()
            name = next((n for n in list(there) + list(old) if n.decode(
                "utf-8", "replace").lower() == low and there.get(
                    n, 1) is not None), name)
        value = there[name] if name in there else old.get(name)
        if value is None:
            raise ValueError("no such name")
        return name, value & (1 << 48) - 1

    def _table(self, folder):
        got = self._tables.get(folder)
        if got is None:
            got = {n: v for n, v in self.pool.table(self.d.objects, folder)
                   if isinstance(v, int)}
            if len(self._tables) > 7:
                self._tables.clear()
            self._tables[folder] = got
        return got

    def _changed(self, folder):
        c = self._file(folder)
        c.say(NAMES)
        if c.holds and c.parent:        # it is a file's, and not shown
            self._file(c.parent).say(ATTRIBUTES)

    def _link(self, folder, name, number, c):
        self.names.setdefault(folder, {})[name] = \
            (c.mode >> 12 & 15) << 60 | number
        c.parent = folder
        self._changed(folder)

    def _unlink(self, folder, name):
        """Takes a name away. The file goes with the last one."""
        name, number = self._look(folder, name)
        self.names.setdefault(folder, {})[name] = None
        self._changed(folder)
        c = self._file(number)
        is_dir = c.mode >> 12 & 15 == 4
        c.links = 0 if is_dir else max(0, c.links - 1)
        if is_dir:
            self._file(folder).links -= 1
        if c.links:
            c.say("a name of it was removed")
            return
        kept = c.frozen()
        kept.parent = folder
        for n, v in (("LINKS", 1), ("SIZE", kept.size), ("PARENT", folder)):
            kept.set(n, v)
        self.removed.append((number, name, folder,
                             self._file(folder).generation, kept))

    # --- the records ----------------------------------------------------------------

    def _do(self, kind, raw, bp, at):
        def n(place):
            return struct.unpack_from("<Q", raw, place)[0]

        def text(start, count=1):
            parts = raw[start:].split(b"\0")
            if len(parts) <= count or not parts[0]:
                raise ValueError("no name")
            return parts[:count]
        if kind in (1, 2, 3, 4) or 14 <= kind <= 19:
            self._create(kind, raw, n, text)
        elif kind in (5, 6):
            self._unlink(n(32), text(40)[0])
        elif kind == 7:
            number = n(40) & (1 << 48) - 1
            c = self._file(number)
            self._link(n(32), text(48)[0], number, c)
            c.links += 1
            c.say("it was given another name")
        elif kind == 8:
            self._rename(n(32), n(40), *text(48, 2))
        elif kind == 22:
            self._swap(n(32), n(40), *text(48, 2))
        elif kind == 23:
            source, target = text(120, 2)
            self._rename(n(32), n(40), source, target)
            self._new(n(48), n(32), source, raw[56:120])
        elif kind in (WRITE, CLONE, 10, 20):
            self._write(kind, raw, n, bp, at)
        elif kind == 11:
            self._attributes(raw, n)
        elif kind in (12, 13):
            self._file(n(32) & (1 << 48) - 1).say(
                "its access list was changed, which is not shown")
        elif kind == 21:
            name, = text(48)
            start = 48 + len(name) + 1
            c = self._file(n(32) & (1 << 48) - 1)
            c.xattrs[name.decode("utf-8", "replace")] = \
                bytes(raw[start:start + n(40)]) if n(40) else None
            c.say(ATTRIBUTES)
        else:
            raise Unsupported("it has a record of a kind that is not known "
                              "(%d)" % kind)

    def _new(self, number, folder, name, raw):
        """`raw` is mode, owner, group, generation, time and device."""
        mode, uid, gid, gen = struct.unpack_from("<4Q", raw)
        c = Change()
        c.mode, c.parent, c.generation = mode, folder, gen
        for at, value in (("MODE", mode), ("UID", uid), ("GID", gid),
                          ("GEN", gen), ("CRTIME", bytes(raw[32:48])),
                          ("RDEV", bytes(raw[48:56]))):
            c.set(at, value)
        is_dir = mode >> 12 & 15 == 4
        c.links = 2 if is_dir else 1
        number &= (1 << 48) - 1
        above = self._file(folder)
        self.files[number] = c
        self.names.pop(number, None)
        if name is not None:
            self._link(folder, name, number, c)
            if is_dir:
                above.links += 1
        return number, c, above

    def _create(self, kind, raw, n, text):
        start = 104
        if kind in (14, 16, 17, 19):    # with an access list
            start = 144
        if kind in (15, 16, 18, 19):    # with more attributes
            start += 60 + struct.unpack_from("<I", raw, start)[0] * 4
        if kind in (14, 16, 17, 19):
            start += (n(128) + 7 & ~7) + n(120) * 8
            for _ in range(n(112)):
                start = raw.index(b"\0", start) + 1
        elif n(56) >> 32 or n(64) >> 32:
            raise ValueError("an owner of another domain")
        if kind == 3:                   # a folder of extended attributes
            number, c, above = self._new(n(40), n(32), None, raw[48:104])
            above.set("XATTR", number)
            c.holds = True
            above.say(ATTRIBUTES)
            return
        names = text(start, 2 if kind == 4 else 1)
        _, c, _ = self._new(n(40), n(32), names[0], raw[48:104])
        if kind == 4:
            c.set("SYMLINK", names[1])
            c.size = len(names[1])

    def _rename(self, source, target, was, name):
        was, number = self._look(source, was)
        c = self._file(number)
        try:
            there = self._look(target, name)
        except ValueError:
            there = None
        if there is not None and there[1] != number:
            self._unlink(target, name)
        self.names.setdefault(source, {})[was] = None
        self._changed(source)
        if c.mode >> 12 & 15 == 4 and source != target:
            self._file(source).links -= 1
            self._file(target).links += 1
        self._link(target, name, number, c)
        c.say("it was moved here" if source != target else
              "it was renamed from %s" % was.decode("utf-8", "replace"))

    def _swap(self, source, target, one, other):
        one, a = self._look(source, one)
        other, b = self._look(target, other)
        for folder, name, number in ((source, one, b), (target, other, a)):
            c = self._file(number)
            self._link(folder, name, number, c)
            c.say("it was exchanged with another")
        if source != target:
            for folder, more in ((source, b), (target, a)):
                self._file(folder).links += self.files[more].mode >> 12 == 4
            for folder, less in ((source, a), (target, b)):
                self._file(folder).links -= self.files[less].mode >> 12 == 4

    def _write(self, kind, raw, n, bp, at):
        number, start, length = n(32) & (1 << 48) - 1, n(40), n(48)
        end = start + length
        if end > END:
            raise ValueError("a place no file has")
        if self.d.kind == 3:            # a volume, whose size stays
            c = self.files.get(number)
            if c is None:
                c = self.files[number] = Change()
                c.new = False
                c.body = Body(self, self.pool.object(self.d.objects, number))
            body = c.body
        else:
            c, body = self._body(number)
        if kind == 10:
            if self.d.kind == 3 or length:
                body.put(start, end)
                c.size = max(c.size, end)
            else:
                self._resize(c, body, start)
            c.say("part of it was cleared" if length else
                  "its length was changed")
        elif kind == CLONE:
            unit, count = n(56), n(64)
            if not unit or 72 + count * 128 > len(raw):
                raise ValueError("a damaged record")
            for i in range(count):
                piece = Pointer(raw[72 + i * 128:200 + i * 128],
                                self.d.objects.key)
                body.put(start + i * unit, min(start + i * unit + unit, end),
                         None if piece.hole else ("pool", piece))
            c.size = max(c.size, end)
            c.say(WRITTEN)
        elif kind == WRITE and len(raw) > CONTENT:
            if len(raw) < CONTENT + length:
                raise ValueError("a damaged record")
            body.put(start, end, ("log", bp), at + CONTENT)
            c.size = max(c.size, end)
            c.say(WRITTEN)
        else:
            c.size = max(c.size, end)
            c.say(WRITTEN)
            if kind == WRITE:
                piece = Pointer(raw[64:192], self.d.objects.key)
                if not piece.hole and length < piece.lsize:
                    start -= start % piece.lsize
                    end = start + piece.lsize
                body.put(start, end, None if piece.hole else ("pool", piece))
        c.attrs.pop("MTIME", None)      # not known any more

    @staticmethod
    def _resize(c, body, size):
        body.put(min(size, c.size), END)
        c.size = size

    def _attributes(self, raw, n):
        number, mask, bits = n(32) & (1 << 48) - 1, n(40), self._system
        c = self._file(number)
        if mask & bits["MODE"]:
            c.mode = c.mode & 0xF000 | n(48) & 0xFFF
            c.set("MODE", c.mode)
            c.say("its permissions were changed")
        for name, at in (("UID", 56), ("GID", 64)):
            if mask & bits[name]:
                c.set(name, n(at) & 0xFFFFFFFF)
                c.say("its owner was changed")
        if mask & bits["SIZE"]:
            c, body = self._body(number)
            self._resize(c, body, n(72))
            c.attrs.pop("MTIME", None)
            c.say("its length was changed")
        for name, at in (("ATIME", 80), ("MTIME", 96)):
            if mask & bits[name]:
                c.set(name, bytes(raw[at:at + 16]))
                c.say("its times were set")
        if mask & bits["MORE"]:
            self._more(c, raw[112:])

    @staticmethod
    def _more(c, raw):
        """What only some systems have: how many words of mask, the mask,
        the flags, and the time of creation."""
        words, asked = struct.unpack_from("<2I", raw)
        if asked & CREATED and 1 <= words <= 8:
            at = 8 * words          # as OpenZFS counts it
            if len(raw) >= at + 16:
                c.set("CRTIME", bytes(raw[at:at + 16]))
                c.say("its time of creation was set")
        if asked & ~CREATED:
            c.say("its flags were changed, which are not shown as changed")


class Unsupported(Exception):
    """A record that is not understood: what follows can depend on it."""


def note(c):
    """What to say of a file that the log has something about."""
    if c.new:
        text = ("This was created just before the pool stopped, and is only "
                "in the pool's log, which Strata has replayed.")
        more = [s for s in c.said if s not in (WRITTEN, NAMES)]
    else:
        text = ("The pool's log has something about this from just before "
                "the pool stopped, and Strata has replayed it")
        more = c.said
    if more:
        text += (" Then " if c.new else ": ") + "; ".join(more) + "."
    elif not c.new:
        text += "."
    if (WRITTEN in c.said or NAMES in c.said) and "MTIME" not in c.attrs:
        text += (" The log does not say when it was last written%s." % (
            "" if c.new else ", so the times are those from before"))
    if c.new and "its permissions were changed" not in c.said:
        text += (" Its permissions are as the program asked for them, and "
                 "can be wider than they were.")
    n = c.body.from_log() if c.body is not None else 0
    if n:
        text += " %d bytes of its content are from the log." % n
    return text
