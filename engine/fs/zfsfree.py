"""Older deleted files of a ZFS pool, from its free space.

The records of files are kept in blocks of 16 KB, packed, and a changed block
is written to a new place. The old one stays in free space until that is used
again, with no pointer left to it. Here free space is searched for them: for
the start of a whole dataset as it was, from which everything under it is
checked by checksum, and for single blocks of records.

A single block does not say which dataset it is of or which objects are in
it. That is told by the files in it that are still there, or by the names in
old copies of the folders they were in. A block that fits nothing, or more
than one place, is left out."""

import collections
import copy
import datetime
import functools
import struct
import zlib

from ..snappy import CorruptStream, lz4_block_decompress
from .zpool import ObjectSet, lzjb

FREE_READ = 2 << 30             # of free space is searched unasked
MAX_FOUND = 50000               # blocks of records that are kept
BLOCK = 16384
SLOTS = BLOCK // 512
CHUNK = 4 << 20
FILE, FOLDER = 19, 20           # kinds of object


class Blocks(object):
    """Objects from single blocks of records: the one a file is in, and
    others of the same dataset for what belongs to the file."""

    def __init__(self, own, rest):
        self.own, self.rest = own, rest

    def slot(self, number, count):
        block, slot = divmod(number, SLOTS)
        raw = self.own.get(block) or self.rest.get(block)
        if raw is None:
            return b""
        return _whole(raw)[slot * 512:(slot + count) * 512]


@functools.lru_cache(256)
def _whole(packed):
    """There can be tens of thousands of these blocks, so they are kept
    packed."""
    return zlib.decompress(packed)


def _records(raw):
    """Whether a block could be one of file records."""
    if len(raw) != BLOCK:
        return False
    files = 0
    for at in range(0, BLOCK, 512):
        kind, shift, levels, n = raw[at:at + 4]
        if not kind:
            continue
        if kind in (FILE, FOLDER):
            files += 1
            if not (9 <= shift <= 20 and 1 <= levels <= 8 and 1 <= n <= 3
                    and raw[at + 4] in (17, 44)):
                # The later part of a large record can hold anything.
                if not any(raw[b + 12] for b in range(max(0, at - 15872), at,
                                                      512)):
                    return False
    return files > 0


def free(pool):
    """[(start, end)] of the free space, or None when it is not known."""
    used = pool.allocated()
    if used is None:
        return None
    out, used = [], sorted(used)
    for at, end, _ in pool.spaces():
        for a, b in used:
            if at <= a < end:
                if a > at:
                    out.append((at, a))
                at = max(at, b)
        if end > at:
            out.append((at, end))
    # The gaps between what is in use come first, as old records are more
    # likely there than in the wide parts that may never have been used.
    return sorted(out, key=lambda s: (s[1] - s[0], s[0]))


def _starts(raw, size, step):
    """The places a packed block, or the start of one, can be at: only a
    sector that starts with a zero."""
    first, at = raw[0:size:step], -1
    while True:
        at = first.find(0, at + 1)
        if at < 0:
            return
        yield at * step


def search(pool, spans, limit=None, progress=None):
    """([block of records, packed], [object set], bytes searched, whether
    that was all)."""
    blocks, sets = {}, {}
    limit = FREE_READ if limit is None else limit
    every = sum(b - a for a, b in spans) or 1
    done = 0
    for start, end in spans:
        at = start
        group = next((g for a, b, g in pool.spaces() if a <= start < b), None)
        step = group.sector if group else pool.sector
        rows = group if group and group.striped else None
        while at < end:
            if done >= limit or len(blocks) >= MAX_FOUND:
                return list(blocks), list(sets), done, False
            size = min(CHUNK, end - at)
            raw = pool.source.read_at(at, size + BLOCK)
            if not raw:
                break
            done += size
            if progress:
                progress(min(1.0, done / every))
            if raw.count(0) == len(raw):
                at += size
                continue
            for off in _starts(raw, min(size, len(raw) - 8), step):
                got = None
                if not raw[off + 1]:
                    n = raw[off + 2] << 8 | raw[off + 3]
                    if 16 < n <= BLOCK * 7 // 8:
                        got = _lz4(raw, off, n, step) if not rows else \
                            _lz4_in_rows(rows, at + off - rows.base, n, step)
                if got is None and raw[off + 1] in (
                        FILE, FOLDER) and raw[off + 5] in (17, 44):
                    # LZJB has no length, but starts with eight plain bytes.
                    try:
                        got = lzjb(raw[off:off + BLOCK], BLOCK)
                    except ValueError:
                        continue
                if got is None:
                    continue
                if _records(got):
                    blocks[zlib.compress(got, 1)] = True
                elif len(got) in (1024, 2048, 4096) and got[0] == 10 and \
                        struct.unpack_from("<Q", got, 704)[0] == 2:
                    sets[got] = True
            at += size
    return list(blocks), list(sets), done, True


def _lz4_in_rows(group, at, n, step):
    """The same in RAID-Z, where the block starts with its parity, before or
    in one case after the first of its content, and goes on in columns."""
    size = -(-(n + 4) // step) * step
    for start in (at - group.parity * step, at):
        if start < 0:
            continue
        try:
            # It is not known when it was written, so how wide the group was
            # then is not either.
            for when in [1 << 62] + [t - 1 for t in group.grown]:
                if group.where(start, size, when)[0][0] != group.base + at:
                    continue
                for raw in group.forms(start, size, when):
                    got = _lz4(raw, 0, n, step)
                    if got is not None:
                        return got
                    break
        except (ValueError, IndexError):
            continue
    return None


def _lz4(raw, off, n, step):
    end = off + 4 + n
    stop = off + -(-(n + 4) // step) * step
    if stop > len(raw) or any(raw[end:stop]):
        return None
    try:
        return bytes(lz4_block_decompress(raw[off + 4:end], BLOCK))
    except CorruptStream:
        return None


class Finder(object):
    def __init__(self, fs, gone, leftover):
        """`leftover` is what the pool's earlier states had with no name:
        {what tells a file from others: the dataset as it was}."""
        self.fs, self.g = fs, gone
        self.live = [d for d in list(fs.datasets.values())
                     if d.snapshot_of is None and fs._open(d) and d.kind == 2
                     # What is needed to decrypt a block is not beside it.
                     and not d.encrypted]
        self.files = {}         # what tells it -> [(changed, links, then)]
        self.folders = {}       # (dataset, object, generation) -> [(.., then)]
        self.at = {}            # (dataset, object) -> {what tells it}
        self.rest = collections.defaultdict(dict)
        self.tables, self.now = {}, {}
        for key, then in leftover.items():
            self.add(then, key[1])

    def run(self, limit=None, progress=None):
        fs, g = self.fs, self.g
        spans = free(fs.pool)
        if spans is None:
            g.whole = False
            return
        blocks, sets, g.searched, whole = search(
            fs.pool, spans, limit, progress and (
                lambda done: progress(done * 0.9)))
        g.full = len(blocks) >= MAX_FOUND
        g.whole = g.whole and whole
        seen = set()
        for raw in sets:
            self._set(raw, seen)
        # Those that can be told by what is still there, and then those that
        # can be by the folders these had.
        left = []
        for i, b in enumerate(blocks):
            if progress and not i % 100:
                progress(0.9 + 0.08 * i / len(blocks))
            if not self._told(b, self._by_live):
                left.append(b)
        while left:
            if progress:
                progress(0.98)
            more = [b for b in left if not self._told(b, self._by_folder)]
            if len(more) == len(left):
                break
            left = more
        g.unplaced = len(left)
        self.left = left
        g.free = sum(b - a for a, b in spans)
        self._list()

    # --- where a block belongs --------------------------------------------------

    def _set(self, raw, seen):
        fs = self.fs
        try:
            objects = ObjectSet(raw)
        except (ValueError, struct.error):
            return
        fits = []
        for d in self.live:
            now, then = fs._inode(d, d.root), self._then(d, objects)
            try:
                was = fs._inode(then, d.root)
            except (ValueError, struct.error):
                was = None
            if now is not None and was is not None and same(now, was):
                fits.append((d, then))
        if len(fits) != 1:
            return
        d, then = fits[0]
        for number, block in fs.pool.changed(objects.meta, d.objects.meta,
                                             seen):
            if len(block) == BLOCK:
                self._keep(then, number, zlib.compress(block, 1))

    @staticmethod
    def _then(d, objects):
        then = copy.copy(d)
        then.objects, then.gone, then.children = objects, -1, []
        then.log = None
        return then

    def _told(self, raw, how):
        got = how(raw)
        if got is None:
            return False
        d, block = got
        then = self._then(d, Blocks({block: raw}, self.rest[d.number]))
        self.rest[d.number].setdefault(block, raw)
        self._keep(then, block, raw)
        return True

    def _inodes(self, d, raw):
        """[(place in the block, file)] of a block, with the numbers it
        would have if it was the first."""
        then, out, slot = self._then(d, Blocks({0: raw}, {})), [], 0
        raw = _whole(raw)
        while slot < SLOTS:
            kind, more = raw[slot * 512], raw[slot * 512 + 12]
            if kind in (FILE, FOLDER):
                # Object 0 cannot be asked for, and no file has it.
                ino = self.fs._inode(then, slot) if slot else None
                if ino is not None and not ino.flags & 1:
                    out.append((slot, ino))
            slot += 1 + (more if kind else 0)
        return out

    def _by_live(self, raw):
        """From files that are still there. Many files can be made in one
        tick of the clock, and then have the same time and transaction, so
        one that looks the same is not enough: its content has to be in the
        same places too, or there have to be more of them."""
        fits = set()
        for d in self.live:
            inodes, places = self._inodes(d, raw), collections.Counter()
            for slot, ino in inodes:
                alike = [n for n in self._numbers(d, ino.parent).get(
                    identity(ino), ()) if self._is(d, n, ino) is not None]
                for num in alike:
                    if num % SLOTS == slot:
                        proof = self._is(d, num, ino)
                        places[num // SLOTS] += 2 if proof or \
                            ino.is_dir and len(alike) == 1 else 1
            fits |= {(d.number, block) for block, n in places.items()
                     if n > 1 and self._agrees(d, block, inodes)}
        return self._only(fits)

    def _is(self, d, num, ino):
        """None if this is not the object with that number. Otherwise
        whether that is certain."""
        now = self._now(d, num)
        if now is None or not same(now, ino) or now.kind != ino.kind:
            return None
        if now.ctime != ino.ctime:
            return False
        if now.size != ino.size or [p.raw for p in now.dnode.pointers] != \
                [p.raw for p in ino.dnode.pointers]:
            return None
        return any(not p.hole for p in ino.dnode.pointers)

    def _agrees(self, d, block, inodes):
        """Whether nothing speaks against a block being there. A number is
        only used again after the file that had it has gone, so what has it
        now is the same file or a later one. And no file is from before the
        top folder of its dataset."""
        top = self._now(d, d.root)
        for slot, ino in inodes:
            num = block * SLOTS + slot
            if top is not None and ino.generation < top.generation:
                return False
            now = self._now(d, num)
            if now is not None and not now.flags & 1:
                if same(now, ino):
                    if self._is(d, num, ino) is None:
                        return False
                elif now.generation <= ino.generation and not (
                        now.generation == ino.generation and
                        redated(now.crtime, ino.crtime)):
                    return False
            if any(key[2] == ino.generation and key[3] != ino.crtime
                   and not redated(key[3], ino.crtime)
                   for key in self.at.get((d.number, num), ())):
                return False
        return True

    def _by_folder(self, raw):
        """From the names in old folders: all files that were in a folder
        have numbers there that put the block in the same place."""
        fits = set()
        for d in self.live:
            inodes = self._inodes(d, raw)
            votes, asked = collections.Counter(), 0
            for slot, ino in inodes:
                known, late = set(), False
                for when, then in self._versions(d, ino.parent):
                    if when < (ino.crtime or ""):
                        continue            # from before the file
                    late = True
                    known |= {num // SLOTS for num in self._names(
                        then, ino.parent)[1] if num % SLOTS == slot}
                if late:
                    asked += 1
                    votes.update(known)
            fits |= {(d.number, block) for block, n in votes.items()
                     if n == asked and n > 1 and
                     self._agrees(d, block, inodes)}
        return self._only(fits)

    def _only(self, fits):
        if len(fits) != 1:
            return None
        number, block = fits.pop()
        return self.fs.datasets[number], block

    def _numbers(self, d, folder):
        """The objects in a folder that is still there, by what tells them
        from others."""
        key = d.number, folder
        if key not in self.tables:
            out = self.tables[key] = {}
            for num in self.fs._names_then(d, folder)[1]:
                ino = self._now(d, num)
                if ino is not None:
                    out.setdefault(identity(ino), []).append(num)
        return self.tables[key]

    def _now(self, d, num):
        """An object as it is now."""
        key = d.number, num
        if key not in self.now:
            if len(self.now) > 200000:
                self.now.clear()
            # As the pool has it, without what is only in the log.
            saved = copy.copy(d)
            saved.log = None
            self.now[key] = self.fs._inode(saved, num)
        return self.now[key]

    def _versions(self, d, num):
        for (number, folder, _), rows in list(self.folders.items()):
            if (number, folder) == (d.number, num):
                for when, _, then in rows:
                    yield when, then

    def _names(self, then, folder):
        key = id(then), folder
        if key not in self.tables:
            self.tables[key] = self.fs._names_then(then, folder)
        return self.tables[key]

    # --- what is in them -----------------------------------------------------------

    def _keep(self, then, block, raw):
        for slot, _ in self._inodes(then, raw):
            self.add(then, block * SLOTS + slot)
        # The first place of the first block is not a file's, any other is.
        if block and _whole(raw)[0] in (FILE, FOLDER):
            self.add(then, block * SLOTS)

    def add(self, then, num):
        ino = self.fs._inode(then, num)
        if ino is None or ino.flags & 1:
            return
        row = ino.ctime or "", ino.links, then
        key = then.number, num, ino.generation, ino.crtime
        self.files.setdefault(key, []).append(row)
        self.at.setdefault(key[:2], set()).add(key)
        if ino.is_dir:
            self.folders.setdefault((then.number, num, ino.generation),
                                    []).append((ino.mtime or "", ino.links,
                                                then))

    def _list(self):
        fs, g = self.fs, self.g
        # The number is certain here, so a file is told by the transaction
        # it was made in. When it was created can be changed on FreeBSD.
        listed = {(d.number, num, fs._inode(d, num).generation)
                  for d, num, _ in g.files if fs._inode(d, num) is not None}
        chosen, files = [], {}
        for key, rows in self.files.items():
            files.setdefault(key[:3], []).extend(rows)
        for key, rows in files.items():
            if key in listed:
                continue
            live = fs.datasets[key[0]]
            now = fs._inode(live, key[1])
            if now is not None and now.generation == key[2]:
                continue
            if key[2] > fs.pool.txg:
                # Of a state that was never finished, so it is newer than
                # what the pool has, and need not have been deleted.
                g.newer += 1
                continue
            # The last form of it that still had a name.
            rows.sort(key=lambda r: (r[1] > 0, r[0]))
            chosen.append((key, rows[-1][2]))
        there = listed | {k for k, _ in chosen}
        for key, then in chosen:
            ino = fs._inode(then, key[1])
            folder, name = self._name(key, ino)
            up = fs._inode(fs.datasets[key[0]], ino.parent)
            if folder is None and up is not None and up.is_dir and \
                    up.generation <= ino.generation:
                folder = key[0], ino.parent, up.generation
            if folder not in there and not (
                    folder and up is not None and
                    up.generation == folder[2]) or folder == key:
                live = fs.datasets[key[0]]
                top = fs._inode(live, live.root)
                folder = key[0], live.root, top.generation
                g.astray.add(len(g.files))
            if name is None:
                name = b"(name not found) object %d" % key[1]
                g.nameless.add(len(g.files))
            g.folders.setdefault(folder, []).append(len(g.files))
            g.files.append((then, key[1], name))

    def _name(self, key, ino):
        """(folder, name): from the first form of the folder that is not
        older than the file, as the number can have been another's."""
        best = None
        for (number, folder, gen), rows in self.folders.items():
            if (number, folder) != (key[0], ino.parent):
                continue
            for when, _, then in rows:
                if when < (ino.crtime or "") or best and best[0] <= when:
                    continue
                names = self._names(then, folder)[1].get(key[1])
                if names:
                    best = when, (number, folder, gen), names[0]
        return best[1:] if best else (None, None)


def identity(ino):
    return ino.generation, ino.crtime


def redated(a, b):
    """Whether two times of creation can be of one file, made in one
    transaction: FreeBSD changes it when a file is given an earlier time.
    Two files of one transaction are made within seconds."""
    try:
        a, b = (datetime.datetime.fromisoformat(x[:19]) for x in (a, b))
    except (TypeError, ValueError):
        return False
    return abs(a - b) > datetime.timedelta(hours=1)


def same(a, b):
    return identity(a) == identity(b)
