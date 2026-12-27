"""UFS, versions 1 and 2: the file system of FreeBSD, and in older forms of
NetBSD, OpenBSD and other systems that come from BSD. Read from the layout in
sys/ufs/ffs/fs.h, sys/ufs/ufs/dinode.h and sys/ufs/ufs/dir.h.

A volume is written in the byte order of the machine that made it. Space is
counted in fragments, of which eight or fewer make a block; only the end of a
small file is in less than a whole block. The volume is divided in cylinder
groups, each with a copy of the superblock and a table of inodes.

Deleting a file leaves its name and inode number in the folder: the entry
before it is made longer, or, for the first of a sector, its number is set to
zero. FreeBSD clears the list of blocks in the inode, so the name is what can
be found, not where the content was."""

import base64
import datetime
import stat as statmod
import struct

from . import hfsjournal, wapbl
from ..vhdx import crc32c
from .damage import Damage, no_record
from .ext4 import (BAD_FOLDER, BAD_FOLDER_MAP, BAD_INODE, BAD_MAP, BAD_XATTR,
                   OUTSIDE, WRONG_INODE)
from .ranges import read_runs
from .streams import UnsupportedStream

PLACES = (65536, 8192, 0, 262144)       # where a superblock can be
MAGIC1, MAGIC2 = 0x011954, 0x19540119
MAGIC2EA = 0x19012038                   # NetBSD's, with extended attributes
MAGICS = tuple(struct.pack(order + "I", magic)
               for magic in (MAGIC1, MAGIC2, MAGIC2EA) for order in "<>")
SB_SIZE = 1376
GROUP_MAGIC = 0x090255

F_UPDATED = 0x80                        # fs_old_flags: the 64-bit fields count
F_SUJ, F_GJOURNAL = 0x08, 0x40
F_WAPBL = 0x100                         # NetBSD; NFSv4 lists on FreeBSD
F_CHECKED = 0x200                       # what fs_metackhash lists has checksums
CHECKED_INODES = 0x4
SNAPSHOT = 0x200000                     # an inode's flag SF_SNAPSHOT
ROOT = 2
DIR_SECTOR = 512
XATTR_VALUE_CAP = 4096
MAX_XATTR = 1 << 20

TYPES = {1: "fifo", 2: "chardev", 4: "dir", 6: "blockdev", 8: "file",
         10: "symlink", 12: "socket"}
OF_MODE = {0x8000: "file", 0x4000: "dir", 0x2000: "chardev",
           0x6000: "blockdev", 0x1000: "fifo", 0xC000: "socket",
           0xA000: "symlink"}
SPACES = {1: "user.", 2: "system."}
FLAGS = ((0x1, "nodump"), (0x2, "user immutable"), (0x4, "user append-only"),
         (0x8, "opaque"), (0x10, "user undeletable"), (0x80, "system"),
         (0x800, "archive"), (0x1000, "read-only"), (0x8000, "hidden"),
         (0x10000, "archived"),
         (0x20000, "system immutable"), (0x40000, "system append-only"),
         (0x100000, "system undeletable"), (SNAPSHOT, "snapshot"))
EPOCH = datetime.datetime(1970, 1, 1)

BAD_GROUPS = ("The record of a cylinder group is damaged. Its files are "
              "listed all the same, from their inodes.")


def _iso(sec, nsec=0):
    if not 0 <= nsec < 1000000000:
        nsec = 0
    try:
        return (EPOCH + datetime.timedelta(
            seconds=sec, microseconds=nsec // 1000)).isoformat() + "Z"
    except OverflowError:
        return None


class Super(object):
    """A superblock, or a copy of one; ValueError if `raw` is not one that
    makes sense."""

    def __init__(self, raw, at=None):
        self.raw = raw
        if len(raw) < SB_SIZE:
            raise ValueError("No UFS superblock.")
        for order in "<>":
            magic, = struct.unpack_from(order + "I", raw, 1372)
            if magic in (MAGIC1, MAGIC2, MAGIC2EA):
                break
        else:
            raise ValueError("No UFS superblock.")
        self.order, self.two = order, magic != MAGIC1
        self.netbsd = magic == MAGIC2EA

        def get(form, where):
            return struct.unpack_from(order + form, raw, where)[0]
        (self.super_at, self.group_at, self.inodes_at, self.data_at,
         self.old_step, self.old_mask, old_time, old_size) = \
            struct.unpack_from(order + "8i", raw, 8)
        self.groups, self.block, self.fragment, self.per_block = \
            struct.unpack_from(order + "4i", raw, 44)
        self.sb_size = get("i", 104)
        self.pointers, self.inodes_per_block = struct.unpack_from(
            order + "2i", raw, 116)
        self.ident = raw[144:152]
        self.cg_size = get("i", 160)
        self.inodes_per_group, self.group_size = struct.unpack_from(
            order + "2i", raw, 184)
        self.is_clean = raw[209]
        self.flags = raw[211]
        self.wide = self.two or bool(self.flags & F_UPDATED)
        self.mounted_on = raw[212:680].split(b"\0")[0].decode(
            "utf-8", "replace")
        self.label = raw[680:712].split(b"\0")[0].decode("utf-8", "replace") \
            if self.wide else ""
        self.home = get("q", 1000) if self.wide else None
        self.time = get("q", 1072) if self.wide else old_time
        self.total = get("q", 1080) if self.wide else old_size
        if self.flags & F_UPDATED:
            self.flags = get("I", 1312)
        self.checked = get("I", 1308) if self.wide and \
            self.flags & F_CHECKED else 0
        self.short_link = get("i", 1320)
        self.new_folders = self.two or get("i", 1324) >= 2
        self.inode_size = 256 if self.two else 128
        self.journal = raw[864], raw[865], struct.unpack_from(
            order + "4Q", raw, 872)
        if not (512 <= self.fragment <= self.block <= 65536
                and self.block >= 4096
                and not self.block & self.block - 1
                and not self.fragment & self.fragment - 1
                and self.per_block == self.block // self.fragment <= 8
                and self.inodes_per_block == self.block // self.inode_size
                and self.pointers == self.block // (8 if self.two else 4)
                and 0 < self.groups and 0 < self.inodes_per_group
                and self.inodes_per_group % self.inodes_per_block == 0
                and 0 < self.super_at < self.group_at < self.inodes_at
                < self.data_at <= self.group_size
                and (self.groups - 1) * self.group_size < self.total
                <= self.groups * self.group_size):
            raise ValueError("The UFS superblock's sizes do not agree.")
        if at is not None and not self._belongs(at):
            raise ValueError("A copy of a UFS superblock, not the first.")

    def _belongs(self, at):
        """Whether this is the first superblock and not the copy that a
        cylinder group has, which can lie where another kind's would be."""
        if self.two:
            return self.home == at
        return at != 65536 and (not self.home or self.home == at)

    @property
    def size(self):
        return self.total * self.fragment

    def start(self, group):
        """The first fragment of a group's records. In the older version
        they are a bit further on in each group."""
        at = group * self.group_size
        return at if self.two else at + self.old_step * (
            group & ~self.old_mask)


def find(source, offset=0):
    """(Super, where) of the volume at `offset`, or None."""
    for at in PLACES:
        raw = source.read_at(offset + at, SB_SIZE)
        if raw[1372:1376] in MAGICS:
            try:
                return Super(raw, at), at
            except ValueError:
                continue
    return None


def detect(source, offset=0):
    got = find(source, offset)
    return got and ("UFS2" if got[0].two else "UFS1")


class Inode(object):
    def __init__(self, fs, num, raw, offset):
        self.num, self.raw, self.table_offset = num, raw, offset
        self.unmapped = False   # whether a part of its map is damaged
        order = fs.sb.order
        self.mode, self.links = struct.unpack_from(order + "Hh", raw, 0)
        self.crtime, self.xattr_size, self.xattr_blocks = None, 0, ()
        if fs.sb.two:
            (self.uid, self.gid, _, self.size, self.blocks, at, mt, ct, bt,
             mn, an, cn, bn, gen, _, self.flags, self.xattr_size) = \
                struct.unpack_from(order + "IIIQQqqqqiiiiIIIi", raw, 4)
            self.xattr_blocks = struct.unpack_from(order + "2q", raw, 96)
            self.map = raw[112:232]
            self.crtime = _iso(bt, bn) if bt not in (0, -1) else None
        else:
            old_uid, old_gid, self.size, at, an, mt, mn, ct, cn = \
                struct.unpack_from(order + "HHQiiiiii", raw, 4)
            self.flags, self.blocks, gen = struct.unpack_from(
                order + "3I", raw, 100)
            self.uid, self.gid = struct.unpack_from(order + "2I", raw, 112)
            if not fs.sb.new_folders:
                self.uid, self.gid = old_uid, old_gid
            self.map = raw[40:100]
        self.generation = gen
        self.atime, self.mtime, self.ctime = (
            _iso(at, an), _iso(mt, mn), _iso(ct, cn))
        if not self.mode and not at and not mt and not ct:
            self.atime = self.mtime = self.ctime = None

    @property
    def kind(self):
        return OF_MODE.get(self.mode & 0xF000, "")

    @property
    def is_dir(self):
        return self.mode & 0xF000 == 0x4000

    @property
    def freed(self):
        return not self.mode


class UfsFS(object):

    root_node = ROOT

    def __init__(self, source):
        self.source = source
        got = find(source)
        if got is None:
            raise ValueError("No UFS superblock that makes sense.")
        self.sb, self.sb_offset = got
        self.disk, self.replayed = source, None
        self._replay()
        sb = self.sb
        self.name = "UFS2" if sb.two else "UFS1"
        self.version = 2 if sb.two else 1
        self.block_size, self.label = sb.block, sb.label
        self.damage, self._told, self._inodes = Damage(), set(), {}
        self._pointer = sb.order + ("%dq" if sb.two else "%dI")
        self._wide = 8 if sb.two else 4
        self._sums = False
        if sb.checked & CHECKED_INODES:
            # Trusted once it is seen to be as expected on this volume.
            at = self.inode_offset(ROOT)
            self._sums = any(self._sum_ok(source.read_at(
                at + n * sb.inode_size, sb.inode_size)) for n in range(3))

    def _replay(self):
        """Reads the volume with the changes waiting in NetBSD's journal in
        their places. `replayed` is then what was done, and stays None if
        none waits."""
        sb = self.sb
        self.journal = wapbl.Journal(self.disk, sb.order, sb.journal, sb.size)
        # Without the first the flag is another system's, for something else.
        self.netbsd = sb.netbsd or self.journal.recorded
        if not sb.flags & F_WAPBL or not self.journal.recorded:
            return
        if self.journal.valid and not self.journal.waiting:
            return
        self.replayed = {"records": 0, "blocks": 0, "damaged": True}
        if not self.journal.valid:
            return
        try:
            sectors = self.journal.replay()
            over = hfsjournal.Overlay(self.disk, self.journal, sectors)
            got = find(over)
        except wapbl.Damaged:
            return
        if got is None or got[1] != self.sb_offset:
            return
        self.source, self.sb = over, got[0]
        self.replayed = {"records": self.journal.records,
                         "blocks": len(sectors), "damaged": False}

    # --- places -----------------------------------------------------------------

    def inode_offset(self, num):
        sb = self.sb
        group, n = divmod(num, sb.inodes_per_group)
        if num < ROOT or group >= sb.groups:
            return None
        return (sb.start(group) + sb.inodes_at) * sb.fragment \
            + n * sb.inode_size

    def _sum_ok(self, raw):
        want, = struct.unpack_from(self.sb.order + "I", raw, 244) \
            if len(raw) == 256 else (None,)
        got = crc32c(raw[:244] + bytes(4) + raw[248:]) ^ 0xFFFFFFFF
        return bool(raw[:2] != b"\0\0" and want == got)

    def inode(self, num):
        """The inode, or None. One that has been freed is given as it is."""
        if num not in self._inodes:
            at, got = self.inode_offset(num), None
            if at is not None:
                raw = self.source.read_at(at, self.sb.inode_size)
                if len(raw) == self.sb.inode_size:
                    got = Inode(self, num, raw, at)
                    if got.mode and not got.kind:
                        got = None
            self._inodes[num] = got
        return self._inodes[num]

    def _note(self, text, ino, where=""):
        self.damage.add(text, "inode %d%s" % (ino.num, where),
                        "ufs:%d" % ino.num)
        if text in (BAD_MAP, OUTSIDE):
            ino.unmapped = True

    def _named_inode(self, num):
        """The inode of a name that is there, with any damage noted."""
        ino = self.inode(num)
        if num not in self._told:
            self._told.add(num)
            if ino is None or ino.freed:
                self.damage.add(BAD_INODE, "inode %d" % num,
                                "ufs:%d" % (num if ino else -num))
            elif self._sums and not self._sum_ok(ino.raw):
                self._note(WRONG_INODE, ino)
        return ino

    # --- where content is -------------------------------------------------------

    def _pointers(self, raw):
        return struct.unpack(self._pointer % (len(raw) // self._wide), raw)

    def _map(self, ino, blocks):
        """[(first block of the file, fragment, blocks)], runs joined. The
        fragment is None for a hole and -1 for a part nothing tells of."""
        sb, out, at = self.sb, [], 0
        step = sb.per_block
        snapshot = ino.flags & SNAPSHOT

        def add(first, count):
            nonlocal at
            count = min(count, blocks - at)
            if count <= 0:
                return
            if out:
                before, start, n = out[-1]
                if first == start and first in (None, -1) or \
                        start not in (None, -1) and first == start + n * step:
                    out[-1] = before, start, n + count
                    at += count
                    return
            out.append((at, first, count))
            at += count

        def one(pointer):
            if snapshot:
                # A snapshot is as long as the volume. What did not change
                # since is not in it but still in its place on the volume.
                add(at * step if pointer == 0 else
                    None if 0 < pointer < step else
                    pointer if 0 < pointer < sb.total else -1, 1)
            elif 0 <= pointer < sb.total:
                add(pointer or None, 1)
            else:
                self._note(OUTSIDE, ino)
                add(-1, 1)

        def tree(pointer, level, seen):
            """The blocks under an indirect block."""
            span = sb.pointers ** level
            if at >= blocks:
                return
            if pointer == 0 or snapshot and pointer < step:
                # See one(): for a snapshot the blocks are still in place.
                add(at * step if snapshot and pointer == 0 else None, span)
                return
            raw = b""
            if 0 < pointer < sb.total and pointer not in seen:
                raw = self.source.read_at(pointer * sb.fragment, sb.block)
            if len(raw) < sb.block:
                self._note(BAD_FOLDER_MAP if ino.is_dir else BAD_MAP, ino)
                add(-1, span)
                return
            for p in self._pointers(raw):
                if at >= blocks:
                    return
                if level == 1:
                    one(p)
                else:
                    tree(p, level - 1, seen | {pointer})

        pointers = self._pointers(ino.map)
        for p in pointers[:12]:
            if at < blocks:
                one(p)
        for level, p in enumerate(pointers[12:15], 1):
            tree(p, level, frozenset())
        if at < blocks:
            self._note(BAD_MAP, ino)
            add(-1, blocks - at)
        return out

    def _short_link(self, ino):
        return ino.kind == "symlink" and (
            not ino.blocks or ino.size < self.sb.short_link) \
            and ino.size <= len(ino.map)

    def runs(self, ino):
        """Where the file's content is, holes included, end to end."""
        if ino.freed or ino.kind not in ("file", "dir", "symlink") \
                or self._short_link(ino):
            return []
        sb = self.sb
        blocks = -(-ino.size // sb.block)
        if ino.size >= 1 << 62:
            self._note(BAD_MAP, ino)
            return []
        out, left = [], ino.size
        for logical, start, count in self._map(ino, blocks):
            size = count * sb.block
            real = start not in (None, -1)
            if real and logical + count == blocks and blocks <= 12:
                # The end of a small file is in fragments.
                size += -(-(ino.size - (blocks - 1) * sb.block)
                          // sb.fragment) * sb.fragment - sb.block
            r = {"offset": start * sb.fragment if real else 0, "length": size,
                 "block": start if real else 0, "blocks": size // sb.fragment,
                 "logical": logical, "sparse": not real,
                 "initialised": True,
                 "used": max(0, min(size, left))}
            if start == -1:
                r["unknown"] = True
            left -= size
            out.append(r)
        return out

    # --- content ----------------------------------------------------------------

    def _target(self, ino):
        """Where a symbolic link points."""
        if self._short_link(ino):
            return bytes(ino.map[:ino.size])
        return read_runs(self.source, self.runs(ino), 0, min(ino.size, 65536))

    def _for(self, entry, stream):
        if stream:
            raise UnsupportedStream(self.name, stream)
        node = entry["inode"]
        return self.inode(node) if node > 0 else None

    def read_file(self, entry, max_bytes=None, stream=""):
        ino = self._for(entry, stream)
        if ino is None:
            return no_record(entry)
        return self.read_range(entry, 0, ino.size if max_bytes is None
                               else min(ino.size, max_bytes))

    def read_range(self, entry, off, length, stream=""):
        ino = self._for(entry, stream)
        if ino is None:
            return no_record(entry)
        if ino.freed:
            if entry.get("deleted"):
                raise ValueError(
                    "This file was deleted, and where its content was is not "
                    "known: its inode no longer says.")
            return no_record(entry)
        if ino.kind == "symlink":
            return self._target(ino)[off:off + length]
        if ino.kind != "file":
            return b""
        return read_runs(self.source, self.runs(ino), off,
                         min(length, max(0, ino.size - off)))

    # --- folders ----------------------------------------------------------------

    def _record(self, b, at, end):
        """(inode, length, type, name) of the folder entry at `at`, or None if
        there is no sound one that ends by `end`."""
        if at + 8 > end:
            return None
        num, size = struct.unpack_from(self.sb.order + "IH", b, at)
        if self.sb.new_folders:
            kind, n = b[at + 6], b[at + 7]
        else:
            kind = 0
            n, = struct.unpack_from(self.sb.order + "H", b, at + 6)
        if n > 255 or at + 8 + n > end:
            return None
        return num, size, kind, bytes(b[at + 8:at + 8 + n])

    def _names(self, ino, told=True):
        """[(name, inode, type)] that a folder has, and the same of what is
        left of names it had."""
        live, left, some = [], [], False
        for r in self.runs(ino):
            if r["sparse"]:
                continue
            for base in range(0, r["used"], self.sb.block):
                some = True
                b = self.source.read_at(r["offset"] + base, min(
                    self.sb.block, r["used"] - base))
                if not b:               # past the end of what there is
                    if told:
                        self._note(BAD_FOLDER, ino, ", block at byte %d"
                                   % (r["offset"] + base))
                    break
                for at in range(0, len(b), DIR_SECTOR):
                    if not self._sector(b, at, min(at + DIR_SECTOR, len(b)),
                                        live, left) and told:
                        self._note(BAD_FOLDER, ino, ", block at byte %d"
                                   % (r["offset"] + base))
        if told and not some:
            self._note(BAD_FOLDER_MAP, ino)
        return live, left

    def _sector(self, b, at, end, live, left):
        """The names in one sector of a folder, which entries do not cross."""
        while at < end:
            got = self._record(b, at, end)
            if got is None:
                return False
            num, size, kind, name = got
            need = 8 + len(name) + 4 & ~3
            if size < 8 or size % 4 or at + size > end or \
                    num and (not name or size < need - 1 & ~3):
                return False
            if num:
                live.append((name, num, kind))
            elif name:                  # the first of the sector was deleted
                left.append((name, 0, kind))
            self._left_names(b, at + (need if num or name else 8), at + size,
                             left)
            at += size
        return True

    def _left_names(self, b, at, end, out):
        while at + 12 <= end:
            got = self._record(b, at, end)
            if got and got[0] >= ROOT and got[3] and got[1] >= 12 and \
                    not got[1] % 4 and min(got[3]) >= 32 and \
                    b"/" not in got[3] and (got[2] in TYPES or
                                            not self.sb.new_folders) and \
                    b[at + 8 + len(got[3]):at + 9 + len(got[3])] == b"\0" \
                    and got[0] < self.sb.groups * self.sb.inodes_per_group:
                out.append((got[3], got[0], got[2]))
                at += 8 + len(got[3]) + 4 & ~3
            else:
                at += 4

    def names_in(self, ino):
        return [row for row in self._names(ino)[0]
                if row[0] not in (b".", b"..")]

    def listdir(self, node=None, path="/"):
        node = ROOT if node is None else node
        ino = self._named_inode(ROOT) if node == ROOT else \
            self.inode(node) if node > 0 else None
        if ino is None or not ino.is_dir:
            return []
        out, here = [], set()
        live, left = self._names(ino)
        for name, num, kind in live:
            if name in (b".", b"..") or num < ROOT:
                continue                # inode 1 hides a name in a union
            here.add((name, num))
            child = self._named_inode(num)
            out.append(self._entry(
                name, num, kind,
                None if child is None or child.freed else child, path))
        numbers = {num for _name, num in here}
        for name, num, kind in dict.fromkeys(left):
            if name in (b".", b"..") or (name, num) in here \
                    or num in numbers:
                continue                # moved within the folder, or renamed
            child = self.inode(num) if num else None
            if child is not None and not child.freed:
                child = None            # the inode is another file's now
            e = self._entry(name, num, kind, child, path)
            e["deleted"] = True
            out.append(e)
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower(),
                                e["deleted"]))
        return out

    def _entry(self, name, num, kind, child, path):
        """`child` is None when only the name is known. The entry's node is
        then negative, or 0 where its number is gone too: opening it must not
        show the file that has the number now."""
        name = name.decode("utf-8", "replace")
        known = child is not None and not child.freed
        kind = child.kind if known else TYPES.get(kind, "")
        node = num if child is not None else -num
        return {
            "name": name, "path": path.rstrip("/") + "/" + name,
            "inode": node, "number": num, "is_dir": kind == "dir",
            "deleted": False, "type": kind,
            "size": child.size if known and kind in ("file", "symlink")
            else 0,
            "mode": statmod.filemode(child.mode) if known else None,
            "uid": child.uid if known else None,
            "gid": child.gid if known else None,
            "links": child.links if known else None,
            "created": child.crtime if child is not None else None,
            "modified": child.mtime if child is not None else None,
            "accessed": child.atime if child is not None else None,
            "changed": child.ctime if child is not None else None,
            "deleted_at": child.ctime if child is not None and child.freed
            else None,
            "system": False, "id": "ufs:%d" % node if node else
            "ufs:%s/%s" % (path.rstrip("/"), name),
        }

    # --- attributes -------------------------------------------------------------

    def xattrs(self, ino, cap=XATTR_VALUE_CAP):
        """[(name, value up to `cap` bytes, whole size)]"""
        size = ino.xattr_size
        if not size or ino.freed:
            return []
        sb, data = self.sb, b""
        if 0 < size <= 2 * sb.block:
            for i, p in enumerate(ino.xattr_blocks):
                want = min(sb.block, size - i * sb.block)
                if want > 0 and 0 < p < sb.total:
                    data += self.source.read_at(p * sb.fragment, want)
                elif want > 0:
                    break
        if len(data) < size or size < 0:
            self._note(BAD_XATTR, ino)
        out, at = [], 0
        while at + 8 <= len(data):
            length, space, pad, n = struct.unpack_from(
                sb.order + "IBBB", data, at)
            head = 7 + n + 7 & ~7
            if length < head + pad or length % 8 or at + length > len(data):
                if length:
                    self._note(BAD_XATTR, ino)
                break
            value = data[at + head:at + length - pad]
            if space:                   # 0 marks space that is not in use
                out.append((SPACES.get(space, "%d." % space)
                            + data[at + 7:at + 7 + n].decode(
                                "utf-8", "replace"),
                            value[:cap], len(value)))
            at += length
        return out

    # --- details ----------------------------------------------------------------

    def stat(self, entry):
        node, sb = entry["inode"], self.sb
        info = {"filesystem": self.name, "cluster_size": sb.block,
                "inode": abs(node)}
        ino = self.inode(node) if node > 0 else None
        if ino is None:
            info["recovery"] = (
                "The folder has this name, and inode %d is empty or damaged."
                % abs(node) if not entry.get("deleted") else
                "Only the name is left. Its inode's number was cleared."
                if not node else
                "Only the name is left. Inode %d belongs to another file "
                "now, or to this one if it was moved to another folder."
                % -node)
            return info
        info.update(inode_offset=ino.table_offset,
                    generation=ino.generation)
        if ino.freed:
            info["recovery"] = (
                "The name was left in the folder, and its inode is free. The "
                "inode no longer says how long the file was or where its "
                "content was, so that cannot be shown; it may still be found "
                "by carving." if entry.get("deleted") else
                "The folder has this name, and inode %d is empty." % ino.num)
            return info
        named = [name for bit, name in FLAGS if ino.flags & bit]
        info.update(mode=statmod.filemode(ino.mode), links=ino.links,
                    uid=ino.uid, gid=ino.gid,
                    flags="0x%08X" % ino.flags
                    + (" (%s)" % ", ".join(named) if named else ""),
                    mapping="inline" if self._short_link(ino)
                    else "block list")
        attrs = self.xattrs(ino)
        if attrs:
            info["xattrs"] = [
                {"name": n, "size": size, "truncated": size > len(v),
                 "value": base64.b64encode(v).decode("ascii")}
                for n, v, size in attrs]
        runs = self.runs(ino)
        if runs:
            info["runs"] = runs
            last = runs[-1]
            spare = last["length"] - last["used"]
            if spare > 0 and ino.kind == "file" and not last["sparse"]:
                info["slack"] = {"offset": last["offset"] + last["used"],
                                 "length": spare}
        if ino.flags & SNAPSHOT:
            info["note"] = (
                "This is a snapshot: an image of the whole volume as it was. "
                "What has not changed since is read from the volume itself. "
                "It can be exported and opened as an image of its own.")
        return info

    def clean(self):
        """Whether the volume was unmounted cleanly."""
        return bool(self.sb.is_clean)

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        sb = self.sb
        return {
            "type": self.name, "version": self.version, "label": sb.label,
            "uuid": sb.ident.hex(), "block_size": sb.block,
            "cluster_size": sb.block, "fragment_size": sb.fragment,
            "blocks": sb.total // sb.per_block,
            "inodes": sb.groups * sb.inodes_per_group,
            "inode_size": sb.inode_size, "groups": sb.groups,
            "byte_order": "little-endian" if sb.order == "<"
            else "big-endian",
            "features": [name for bit, name in (
                (0x2, "soft updates"), (F_SUJ, "soft updates journal"),
                (0x10, "POSIX access lists"), (F_GJOURNAL, "journal (gjournal)"),
                (0x100, "journal (WAPBL)" if self.netbsd
                 else "NFSv4 access lists"), (F_CHECKED, "checksums"))
                if sb.flags & bit],
            "last_mounted_on": sb.mounted_on, "clean": self.clean(),
            "last_written": _iso(sb.time),
            "journal_replayed": self.replayed,
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        out, seen, stack = [], {ROOT}, [ROOT]
        while stack:
            ino = self.inode(stack.pop())
            if ino is None or not ino.is_dir:
                continue
            for _name, num, _kind in self.names_in(ino):
                child = self.inode(num)
                if child is None or num in seen:
                    continue
                seen.add(num)
                if child.is_dir:
                    stack.append(num)
                elif child.kind == "file" and not child.flags & SNAPSHOT:
                    out += [(r["offset"], r["offset"] + r["length"])
                            for r in self.runs(child) if not r["sparse"]]
        return out
