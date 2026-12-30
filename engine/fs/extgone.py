"""Deleted files on ext volumes, listed by name.

Deleting a file takes its name out of the folder and clears its inode. Linux
before 5.13 left the name in the unused part of the folder's block; later
versions wipe it. Either way the journal keeps older copies of the folder's
blocks and of the inodes, for as long as nothing has been written over them.
What is listed here comes from those copies, and says so.

An inode number is used again as soon as it is free, so a number alone does
not say which file is meant. Each file that had the number has its own
generation (a random number the kernel gives an inode when it makes a file),
and that is what tells them apart here. A deleted file's node is its inode
number with, above bit 32, the journal block its inode was read from: that
names one file, and stays the same each time the volume is opened."""

import struct
import zlib

# In place of a journal block: the inode as it is on disk in a volume whose
# journal has a newer copy, and a name whose inode is no longer known.
NAME_ONLY = (1 << 21) - 1
ON_DISK = NAME_ONLY - 1

FL_INDEX = 0x1000
S_IFDIR = 0x4000
TYPES = {1: 0x8000, 2: 0x4000, 3: 0x2000, 4: 0x6000, 5: 0x1000, 6: 0xC000,
         7: 0xA000}


def split(node):
    return node & 0xFFFFFFFF, node >> 32


def _is_text(name):
    try:
        return len(name) > 3 and name.decode("utf-8").isprintable()
    except UnicodeDecodeError:
        return False


class _File(object):
    """One file that had an inode number."""
    __slots__ = ("gen", "kind", "first", "best", "links", "dtime", "live")

    def __init__(self, gen, kind, first):
        self.gen, self.kind, self.first = gen, kind, first
        self.best = None                # (sequence, where): last live copy
        self.links = self.dtime = 0
        self.live = False


class Gone(object):
    def __init__(self, fs):
        self.fs = fs
        self.journal = fs.journal
        self._tables = {}
        self._named = {}        # what names() gave for a folder
        self._bitmaps = {}

    # --- older copies ----------------------------------------------------------

    def _copies(self, block):
        """[(sequence, where)] of the older copies of a block, oldest first."""
        j = self.journal
        if not j.valid:
            return []
        out = [(seq, at) for seq, at, _ in j.block_index.get(block, ())
               if seq in j.committed and at < ON_DISK]
        if self.fs.overlay is not None and block in self.fs.overlay:
            out.append((j.sequence - 1, ON_DISK))
        out.sort()
        return out

    def _read(self, block, where):
        if where == ON_DISK:
            fs = self.fs
            return fs.disk.read_at(block * fs.block_size, fs.block_size)
        return self.journal.copy_of(block, where)

    def _table(self, block):
        """For one block of the inode table: its older copies of each inode,
        and the files those were. {slot: ([(seq, where)], [_File])}"""
        got = self._tables.get(block)
        if got is not None:
            return got
        size, out = self.fs.inode_size, {}
        for seq, where in self._copies(block):
            raw = self._read(block, where)
            for slot in range(len(raw) // size):
                at = slot * size
                mode, links = struct.unpack_from("<H24xH", raw, at)
                if not mode:
                    continue
                dtime, = struct.unpack_from("<I", raw, at + 20)
                gen, = struct.unpack_from("<I", raw, at + 100)
                copies, files = out.setdefault(slot, ([], []))
                copies.append((seq, where, gen, mode & 0xF000))
                self._note(files, seq, where, gen, mode, links, dtime)
        self._tables[block] = out
        return out

    def _note(self, files, seq, where, gen, mode, links, dtime):
        f = files[-1] if files else None
        if f is None or (f.gen, f.kind) != (gen, mode & 0xF000):
            f = _File(gen, mode & 0xF000, seq)
            files.append(f)
        f.live = bool(links) and not dtime
        if f.live:
            f.best, f.links, f.dtime = (seq, where), links, 0
        elif dtime > self.fs.inodes_count:
            # Until it is freed, a deleted inode has the number of the next
            # one waiting where its deletion time goes.
            f.dtime = dtime

    def _place(self, num):
        """The inode table block that has an inode, and its slot there."""
        fs = self.fs
        at = fs.inode_offset(num)
        if at is None or fs.inode_size > fs.block_size:
            return None, None
        return at // fs.block_size, at % fs.block_size // fs.inode_size

    def _history(self, num):
        block, slot = self._place(num)
        if block is None:
            return [], []
        copies, files = self._table(block).get(slot, ((), ()))
        return copies, files

    def file_at(self, num, seq):
        """The file that had an inode number when transaction `seq` was
        written, and whether it still has it. None when nothing says."""
        files = self._history(num)[1]
        hit = None
        for f in files:
            if hit is None or f.first <= seq:
                hit = f
        now = self.fs.inode(num)
        if now is None or not now.mode:
            return hit, False
        same = (now.generation, now.mode & 0xF000)
        if hit is None:
            hit = _File(same[0], same[1], 0)
        if (hit.gen, hit.kind) != same:
            return hit, False
        if now.deleted and now.dtime > self.fs.inodes_count:
            hit.dtime = now.dtime
        return hit, not now.deleted

    # --- a deleted file's inode ------------------------------------------------

    def inode(self, node):
        """The inode a deleted file's node stands for, or None."""
        from .ext4 import Inode
        num, where = split(node)
        if where == NAME_ONLY and num > self.fs.inodes_count:
            block, slot = 0, 0          # a name without a number
        else:
            block, slot = self._place(num)
        if block is None:
            return None
        fs, seq = self.fs, None
        if where == NAME_ONLY:
            ino = Inode(num, bytes(max(fs.inode_size, 128)), fs)
            ino.atime = ino.mtime = ino.ctime = None
            ino.table_offset = None
        else:
            seq = next((s for s, w in self._copies(block) if w == where),
                       None)
            if seq is None:
                return None
            size = fs.inode_size
            raw = self._read(block, where)[slot * size:(slot + 1) * size]
            if len(raw) < 128:
                return None
            ino = Inode(num, raw, fs)
            if where == ON_DISK:
                ino.table_offset = fs.inode_offset(num)
                ino.read_block = lambda b: self._read(b, ON_DISK)
            else:
                ino.table_offset = self.journal.place_of(where) + slot * size
                ino.read_block = self.journal._reader_as_of(seq)
        ino.deleted = True
        ino.origin = {"sequence": seq, "where": where}
        return ino

    def in_use(self, runs):
        """(blocks of these runs in use now, blocks in all)."""
        fs = self.fs
        used = total = 0
        for r in runs:
            if r["sparse"]:
                continue
            for b in range(r["block"], r["block"] + r["blocks"]):
                total += 1
                group, bit = divmod(b - fs.first_data_block,
                                    fs.blocks_per_group)
                bitmap = self._bitmap(group)
                used += bit // 8 < len(bitmap) and \
                    bitmap[bit // 8] >> (bit % 8) & 1
        return used, total

    def _bitmap(self, group):
        if group not in self._bitmaps:
            fs, raw = self.fs, b""
            gds = fs._group_descriptors()
            if 0 <= group < len(gds) and not gds[group]["blocks_unused"]:
                raw = fs._read_block(gds[group]["block_bitmap"])
            self._bitmaps[group] = raw
        return self._bitmaps[group]

    # --- names -----------------------------------------------------------------

    def _nameless(self, ino, name):
        """The node of a name whose entry no longer has an inode number: in
        place of it a number past those of the volume, made from the name."""
        first = self.fs.inodes_count + 1
        left = 0xFFFFFFFF - first
        key = b"%d/" % ino.num + name.encode("utf-8", "surrogatepass")
        return first + zlib.crc32(key) % max(left, 1) | NAME_ONLY << 32

    def _leftovers(self, data, indexed):
        """Names left in the unused part of a folder's block. The first entry
        of a block stays when its file is deleted, without its number (0). A
        block that became part of a large folder's index keeps the names it
        had, past the end of what the index uses. The index can end on the
        number of the first of them."""
        fs, out, i = self.fs, [], 0
        while i + 8 <= len(data):
            inum, rec_len, name_len = struct.unpack_from("<IHB", data, i)
            if rec_len < 8 or i + rec_len > len(data):
                break
            end = i + rec_len
            at, index_end = i + ((8 + name_len + 3) & ~3) if inum else i, None
            if indexed and data[i + 8:i + 10] == b".." and name_len == 2:
                index_end = self._past_index(data, i + 20)
            elif indexed and not inum and rec_len == len(data):
                index_end = self._past_index(data, 8)
            if index_end:
                at = index_end - 4
            while at + 12 <= end:
                num, rl, nl, kind = struct.unpack_from("<IHBB", data, at)
                name = data[at + 8:at + 8 + nl]
                if (nl
                        and rl >= 8 + nl and not rl % 4
                        and at + rl <= len(data) and at + 8 + nl <= end
                        and (kind in TYPES if fs.has_filetype else not kind)
                        and min(name) >= 32 and b"/" not in name
                        and (num or fs.has_filetype)
                        and name not in (b".", b"..")
                        and (not num or fs.first_ino <= num <= fs.inodes_count
                             or fs.has_filetype and _is_text(name))):
                    # A number no file has was written over; the rest is a
                    # whole entry.
                    if at + 4 == index_end or \
                            not fs.first_ino <= num <= fs.inodes_count:
                        num = 0
                    out.append((num, name.decode("utf-8", "replace"), kind))
                    at += (8 + nl + 3) & ~3
                else:
                    at += 4
            i = end
        return out

    @staticmethod
    def _past_index(data, at):
        """Where the unused part of a block of an index begins, whose list
        of blocks is at `at`."""
        if at + 4 > len(data):
            return len(data)
        most, used = struct.unpack_from("<HH", data, at)
        if not 0 < used <= most or at + most * 8 > len(data):
            return len(data)
        return at + used * 8

    def _folder_copies(self, ino):
        """[(sequence, folder block's bytes)] for a folder: the journal's
        copies made while the folder had the block."""
        fs = self.fs
        gen, kind = ino.generation, ino.mode & 0xF000
        gone = ino.origin
        owned, seen = [], {}            # (sequence, blocks it had)
        for seq, where, g, k in self._history(ino.num)[0]:
            if (g, k) != (gen, kind):
                continue
            old = self.inode(ino.num | where << 32)
            if old is None:
                continue
            if old.inline:
                yield seq, None, old
                continue
            key = old.block_area
            if key not in seen:
                seen[key] = {b for r in fs.runs(old) if not r["sparse"]
                             for b in range(r["block"],
                                            r["block"] + r["blocks"])}
            owned.append((seq, seen[key]))
        if not gone and not ino.inline:
            mine = {b for r in fs.runs(ino) if not r["sparse"]
                    for b in range(r["block"], r["block"] + r["blocks"])}
            owned.append((float("inf"), mine))
        for block in set().union(*[b for _, b in owned]) if owned else ():
            for seq, where in self._copies(block):
                # Changing a folder changes its inode, in the same
                # transaction. A copy from before the first of the folder's
                # inode is from when the block was another folder's.
                had = ()
                for s, blocks in owned:
                    if s <= seq:
                        had = blocks
                if block in had:
                    yield seq, self._read(block, where), None

    def names(self, ino, live):
        """Deleted entries of a folder: [(name, kind, node, _File)]. `live`
        is what the folder lists now, as {(inode, name)}."""
        key = ino.num, ino.generation, (ino.origin or {}).get("where")
        got = self._named.get(key)
        if got is None:
            got = self._named[key] = self._names(ino, live)
        return got

    def _names(self, ino, live):
        fs = self.fs
        found = {}          # (inode, generation) -> {name: (seq, kind, file)}
        bare = {}           # names whose inode is not known
        blank = {}          # names whose entry has no number any more
        indexed = bool(ino.flags & FL_INDEX)

        def left(entries, seq):
            for num, name, kind in entries:
                if not num:
                    blank[name] = kind
                    continue
                files = [f for f in self._history(num)[1]
                         if not f.live and f.first <= seq]
                now = fs.inode(num)
                f = files[-1] if files else None
                if f is None and now is not None and now.mode \
                        and now.deleted:
                    f = self.file_at(num, seq)[0]
                if f is not None and (not kind or TYPES[kind] == f.kind):
                    keep(num, name, kind, seq, f)
                elif (num, name) not in live:
                    # The number is another file's by now, or the file was
                    # only renamed: nothing here says which.
                    bare[num, name] = kind

        def keep(num, name, kind, seq, f):
            names = found.setdefault((num, f.gen, f.kind), {})
            if name not in names or names[name][0] < seq:
                names[name] = seq, kind, f

        for seq, data, old in self._folder_copies(ino):
            entries = fs._dir_entries(old) if old is not None \
                else fs._parse_dirents(data)
            for num, name, kind in entries:
                f, still = self.file_at(num, seq)
                if still:
                    continue            # it is there, perhaps renamed
                if f is None:
                    if (num, name) not in live:
                        bare[num, name] = kind
                else:
                    keep(num, name, kind, seq, f)
            if data is not None:
                left(self._leftovers(data, indexed), seq)
        if not ino.inline and not ino.origin and not fs.anothers(ino):
            data = fs.read_inode_data(ino)
            for at in range(0, len(data), fs.block_size):
                left(self._leftovers(data[at:at + fs.block_size], indexed),
                     float("inf"))

        out, known = [], set()
        for (num, gen, kind_bits), names in found.items():
            f = next(iter(names.values()))[2]
            if f.links < 2 or kind_bits == S_IFDIR:
                # One name at a time: the others are what it was called
                # before it was renamed.
                last = max(names, key=lambda n: names[n][0])
                for name in set(names) - {last}:
                    # Only what is in the folder itself: the journal can have
                    # a name for every step of replacing a file.
                    if (num, name) not in live and \
                            names[name][0] == float("inf"):
                        bare.setdefault((num, name), names[name][1])
                names = {last: names[last]}
            now = fs.inode(num)
            for name, (seq, kind, f) in names.items():
                known.add((num, name))
                if f.best:
                    node = num | f.best[1] << 32
                elif now is not None and now.deleted and \
                        now.generation == gen:
                    node = num
                else:
                    node = num | NAME_ONLY << 32
                out.append((name, kind, node, f))
        for (num, name), kind in bare.items():
            if (num, name) not in known:
                out.append((name, kind, num | NAME_ONLY << 32, None))
        listed = {e[0] for e in out}.union(name for _n, name in live)
        for name, kind in blank.items():
            if name not in listed:      # or it is that file, listed already
                out.append((name, kind, self._nameless(ino, name), None))
        return [e for e in out if not (e[2] >> 32 == 0
                                       and (e[2], e[0]) in live)]
