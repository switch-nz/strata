"""The Btrfs log tree, replayed into memory, the way the kernel's
fs/btrfs/tree-log.c does it.

Btrfs writes its trees out every 30 seconds or so. A program that asks for a
file to be made safe before that gets the file's items put in a log tree, one
for each subvolume, and the next mount carries them over. What is worked out
here is which items of a subvolume change, are added or go.

The log has whole inodes, and for a folder the ranges of its index that the
log speaks for: a name of the folder's in such a range that is not in the log
was removed."""

import struct

INODE_ITEM, INODE_REF, INODE_EXTREF, XATTR_ITEM = 1, 12, 13, 24
LOG_INDEX, DIR_INDEX, EXTENT_DATA = 72, 96, 108
LAST = (1 << 64) - 1


class Replay(object):
    """`log` is {key: data} of one subvolume's log. After run(), `changed` is
    what differs from the subvolume's tree."""

    def __init__(self, fs, tree, log, refs_of, names_of):
        self.fs, self.tree, self.log = fs, tree, log
        self._refs_of, self._names_of = refs_of, names_of
        self.changed = {}           # key -> data, or None when it is gone
        self.folders = {}           # folder -> what it has, see folder()
        self.links = {}             # inode -> {(folder, name): index}
        self.mine = {}              # inode -> its keys in `changed`
        self.by_inode = {}
        for key in sorted(log):
            self.by_inode.setdefault(key[0], []).append(key)

    def items(self, num, first, last=None):
        """An inode's items as they are so far."""
        last = first if last is None else last
        out = {key: data for key, data in self.fs.stored(
            self.tree, num, first, last)}
        for key in self.mine.get(num, ()):
            if not first <= key[1] <= last:
                continue
            if self.changed[key] is None:
                out.pop(key, None)
            else:
                out[key] = self.changed[key]
        return out

    def put(self, key, data):
        self.changed[key] = data
        self.mine.setdefault(key[0], set()).add(key)

    def run(self):
        """Returns the inodes that are gone."""
        nums = []
        for num, keys in self.by_inode.items():
            raw = self.log.get((num, INODE_ITEM, 0))
            # One without a link was made to have no name, and is gone.
            if raw is None or len(raw) < 160 or \
                    not struct.unpack_from("<I", raw, 40)[0]:
                continue
            nums.append((num, raw))
        for num, raw in nums:
            self.inode(num, raw)
        for num, _ in nums:
            for key in self.by_inode[num]:
                if key[1] == DIR_INDEX:
                    for to, kind, name, _, ftype in self._names_of(
                            self.log[key]):
                        if kind == INODE_ITEM and self.exists(to):
                            self.link(num, name, to, key[2], ftype)
        for num, _ in nums:
            for key in self.by_inode[num]:
                if key[1] == XATTR_ITEM:
                    self.put(key, self.log[key])
                elif key[1] in (INODE_REF, INODE_EXTREF):
                    self.refs(num, key)
                elif key[1] == EXTENT_DATA:
                    self.extent(key)
        gone = []
        for num, have in self.links.items():
            item = self.items(num, INODE_ITEM).get((num, INODE_ITEM, 0))
            if item is None:
                continue
            if not have:
                self.put((num, INODE_ITEM, 0), None)
                gone.append(num)
            else:
                self.put((num, INODE_ITEM, 0), item[:40] + struct.pack(
                    "<I", len(have)) + item[44:])
        return gone

    def exists(self, num):
        return bool(self.items(num, INODE_ITEM))

    # --- one inode --------------------------------------------------------------

    def inode(self, num, raw):
        key = (num, INODE_ITEM, 0)
        for k in self.items(num, XATTR_ITEM):
            if k not in self.log:
                self.put(k, None)
        mode, = struct.unpack_from("<I", raw, 52)
        if mode & 0xF000 == 0x4000:
            self.removed_names(num)
        old = self.items(num, INODE_ITEM).get(key)
        if old is not None and not struct.unpack_from("<Q", raw)[0]:
            # Logged only to say that it exists. A size is given when the
            # file had been made safe before.
            size = raw[16:24]
            if mode & 0xF000 == 0x8000 and size != bytes(8):
                raw = old[:16] + size + old[24:]
            else:
                raw = old
        self.put(key, raw)
        if mode & 0xF000 == 0x8000:
            size, = struct.unpack_from("<Q", raw, 16)
            self.drop(num, -(-size // self.fs.sector) * self.fs.sector, LAST)

    def removed_names(self, num):
        spans = [(key[2], struct.unpack_from("<Q", self.log[key])[0])
                 for key in self.by_inode[num]
                 if key[1] == LOG_INDEX and len(self.log[key]) >= 8]
        if not spans:
            return
        for key, (to, kind, name) in list(self.folder(num)[1].items()):
            if key not in self.log and \
                    any(a <= key[2] <= b for a, b in spans):
                self.unlink(num, name, to, kind, key)

    # --- names ------------------------------------------------------------------

    def links_of(self, num):
        if num not in self.links:
            have = self.links[num] = {}
            for key, data in self.items(num, INODE_REF, INODE_EXTREF).items():
                for parent, index, name in self._refs_of(
                        key[1], key[2], data):
                    have[parent, name] = index
        return self.links[num]

    def folder(self, num):
        """({name: key}, {key: (inode, type, name)}) of a folder."""
        if num not in self.folders:
            names, places = self.folders[num] = {}, {}
            for key, data in self.items(num, DIR_INDEX).items():
                for to, kind, name, _, _ in self._names_of(data):
                    names[name], places[key] = key, (to, kind, name)
        return self.folders[num]

    def unlink(self, parent, name, num, kind, key):
        self.put(key, None)
        names, places = self.folder(parent)
        names.pop(name, None)
        places.pop(key, None)
        if kind == INODE_ITEM:
            self.links_of(num).pop((parent, name), None)

    def link(self, parent, name, num, index, ftype):
        """A name for an inode, instead of whatever has the name or its
        place in the folder now."""
        key = (parent, DIR_INDEX, index)
        names, places = self.folder(parent)
        for k in {key, names.get(name, key)}:
            to, kind, had = places.get(k, (None, None, None))
            if (k, to, had) == (key, num, name):
                self.links_of(num)[parent, name] = index
                return
            if to is not None:
                self.unlink(parent, had, to, kind, k)
        self.put(key, struct.pack("<QBQQHHB", num, INODE_ITEM, 0, 0, 0,
                                  len(name), ftype) + name)
        names[name], places[key] = key, (num, INODE_ITEM, name)
        self.links_of(num)[parent, name] = index

    def refs(self, num, key):
        """The names an inode has in one folder. Those it had there and that
        are not in the log are gone."""
        new = self._refs_of(key[1], key[2], self.log[key])
        have = self.links_of(num)
        keep = {(parent, name) for parent, _, name in new}
        parents = {parent for parent, _, _ in new}
        for (parent, name), index in list(have.items()):
            if parent in parents and (parent, name) not in keep:
                self.unlink(parent, name, num, INODE_ITEM,
                            (parent, DIR_INDEX, index))
        raw = self.items(num, INODE_ITEM)[num, INODE_ITEM, 0]
        ftype = {8: 1, 4: 2, 2: 3, 6: 4, 1: 5, 12: 6, 10: 7}.get(
            struct.unpack_from("<I", raw, 52)[0] >> 12, 0)
        for parent, index, name in new:
            if parent != num and self.exists(parent):
                self.link(parent, name, num, index, ftype)

    # --- content ----------------------------------------------------------------

    def extent(self, key):
        raw = self.log[key]
        if len(raw) < 21 or raw[20] and len(raw) < 53:
            return
        length, = struct.unpack_from("<Q", raw, 45 if raw[20] else 8)
        if not raw[20]:
            length = -(-length // self.fs.sector) * self.fs.sector
        self.drop(key[0], key[2], key[2] + length)
        self.put(key, raw)

    def drop(self, num, start, end):
        """Takes a range out of a file. An extent with a part outside keeps
        that part."""
        for key, raw in self.items(num, EXTENT_DATA).items():
            if len(raw) < 21 or raw[20] and len(raw) < 53:
                continue
            at = key[2]
            if not raw[20]:
                if start <= at < end:
                    self.put(key, None)
                continue
            skip, length = struct.unpack_from("<QQ", raw, 37)
            if at >= end or at + length <= start:
                continue
            self.put(key, raw[:45] + struct.pack("<Q", start - at)
                     if at < start else None)
            if at + length > end:
                cut = end - at
                self.put((num, EXTENT_DATA, end), raw[:37] + struct.pack(
                    "<QQ", skip + cut, length - cut))
