"""XFS, versions 4 and 5, read from the layout in the kernel's
fs/xfs/libxfs/xfs_format.h, xfs_da_format.h and xfs_log_format.h.

Everything on disk is big-endian. An inode number is a place: the
allocation group, the block in it and the slot in that block, packed into
one number by the superblock's log2 sizes. Block numbers are packed the
same way, so neither is a plain count from the start of the volume.

Deleting a file frees its folder entry and its inode and clears little of
either. The folder keeps the name with all but the top of its inode number,
and the inode keeps the list of blocks but not the file's size or type. A
folder small enough to be kept in its inode closes the gap instead, and what
was at its end stays behind that. The log has more: see xfsgone."""

import base64
import datetime
import stat as statmod
import struct
import threading

from . import xlog
from ..vhdx import crc32c
from .damage import Damage, no_record
from .ext4 import (BAD_FOLDER, BAD_FOLDER_MAP, BAD_INODE, BAD_MAP, BAD_XATTR,
                   OUTSIDE, WRONG_FOLDER, WRONG_INODE)
from .ranges import read_runs
from .streams import UnsupportedStream
from .xfsgone import LOGGED, History

FTYPE = 0x1             # sb_features_incompat
BIGTIME = 0x8
FEATURES2_FTYPE = 0x200

DEV, LOCAL, EXTENTS, BTREE = 0, 1, 2, 3
F2_BIGTIME, F2_NREXT64 = 0x8, 0x10
REALTIME = 0x1

# A folder's data is in the first 32 GB of its file; what follows is index.
LEAF_OFFSET = 1 << 35
XATTR_VALUE_CAP = 4096
XATTR_BLOCKS = 4096

TYPES = {1: "file", 2: "dir", 3: "chardev", 4: "blockdev", 5: "fifo",
         6: "socket", 7: "symlink"}
OF_MODE = {0x8000: "file", 0x4000: "dir", 0x2000: "chardev",
           0x6000: "blockdev", 0x1000: "fifo", 0xC000: "socket",
           0xA000: "symlink"}
EPOCH = datetime.datetime(1970, 1, 1)


WRONG_MAP = ("The checksum of a block that says where a file's content is is wrong: "
             "what is read of the file may be wrong.")
BAD_LINK = ("The block that holds where a symbolic link points is damaged: "
            "the target is missing or wrong here.")


def _iso(sec, nsec):
    if not 0 <= nsec < 1000000000:
        nsec = 0
    try:
        return (EPOCH + datetime.timedelta(
            seconds=sec, microseconds=nsec // 1000)).isoformat() + "Z"
    except OverflowError:
        return None


class Inode(object):
    def __init__(self, fs, num, raw, offset):
        self.fs, self.num, self.raw, self.table_offset = fs, num, raw, offset
        self.unmapped = False   # whether a part of its map is damaged
        (self.mode, self.version, self.format, onlink, self.uid, self.gid,
         self.links) = struct.unpack_from(">HBBHIII", raw, 2)
        if self.version < 2:
            self.links = onlink
        self.size, = struct.unpack_from(">Q", raw, 56)
        self.nextents, self.nattr, forkoff, self.aformat = \
            struct.unpack_from(">IHBB", raw, 76)
        self.flags, self.generation = struct.unpack_from(">HI", raw, 90)
        base = 176 if self.version >= 3 else 100
        flags2 = struct.unpack_from(">Q", raw, 120)[0] \
            if self.version >= 3 else 0
        if flags2 & F2_NREXT64:
            self.nextents, = struct.unpack_from(">Q", raw, 24)
            self.nattr, = struct.unpack_from(">I", raw, 76)
        self.reflink = bool(flags2 & 2)
        split = base + forkoff * 8 if forkoff else len(raw)
        self.fork = raw[base:split]
        self.attr_fork = raw[split:] if forkoff else b""

        def when(at):
            if flags2 & F2_BIGTIME:
                ns, = struct.unpack_from(">Q", raw, at)
                return _iso(ns // 1000000000 - (1 << 31), ns % 1000000000)
            return _iso(*struct.unpack_from(">iI", raw, at))
        self.atime, self.mtime, self.ctime = when(32), when(40), when(48)
        self.crtime = when(144) if self.version >= 3 else None
        # From the log, as it was before it was deleted, and when that was.
        # `sure` is whether the log also has its name and its folders'.
        self.logged, self.deleted, self.known = False, None, True
        self.sure = False

    @property
    def kind(self):
        return OF_MODE.get(self.mode & 0xF000, "")

    @property
    def is_dir(self):
        return self.mode & 0xF000 == 0x4000

    @property
    def freed(self):
        return not self.mode


class XfsFS(object):
    name = "XFS"

    def __init__(self, source):
        self.source = self.disk = source
        sb = source.read_at(0, 512)
        if len(sb) < 264 or sb[:4] != b"XFSB":
            raise ValueError("No XFS superblock at the start of the volume.")
        (self.block_size, self.blocks_count) = struct.unpack_from(">IQ", sb, 4)
        self.rblocks, = struct.unpack_from(">Q", sb, 16)
        self.uuid = sb[32:48].hex()
        self.logstart, self.root_node = struct.unpack_from(">QQ", sb, 48)
        (self.agblocks, self.agcount, _, self.logblocks, versionnum, _,
         self.inode_size) = struct.unpack_from(">IIIIHHH", sb, 84)
        self.label = sb[108:120].split(b"\0")[0].decode("utf-8", "replace")
        (blocklog, _, inodelog, self.inopblog, self.agblklog) = \
            struct.unpack_from(">5B", sb, 120)
        self.inodes_count, self.inodes_free, self.blocks_free = \
            struct.unpack_from(">QQQ", sb, 128)
        dirblklog = sb[192]
        self.version = versionnum & 15
        features2, = struct.unpack_from(">I", sb, 200)
        incompat, = struct.unpack_from(">I", sb, 216)
        self.v5 = self.version == 5
        self.incompat = incompat if self.v5 else 0
        self.ftype = bool(incompat & FTYPE) if self.v5 else \
            bool(versionnum & 0x8000 and features2 & FEATURES2_FTYPE)
        if self.version not in (4, 5) or not versionnum & 0x2000:
            raise ValueError("This XFS volume is of version %d with an old "
                             "folder format, which Strata does not read."
                             % self.version)
        if (1 << blocklog != self.block_size or not 9 <= blocklog <= 16
                or 1 << inodelog != self.inode_size
                or not 8 <= inodelog <= 11
                or self.inopblog != blocklog - inodelog
                or not self.agblocks or not self.agcount
                or 1 << self.agblklog < self.agblocks or self.agblklog > 31
                or dirblklog + blocklog > 16):
            raise ValueError("The XFS superblock's sizes do not agree.")
        self.dir_block = self.block_size << dirblklog
        self._inodes = {}
        self.damage, self._told = Damage(), set()
        self.fork_at = 176 if self.v5 else 100
        self._gone, self._lock = None, threading.RLock()
        self.meta_uuid = sb[248:264] if incompat & 4 and self.v5 \
            else sb[32:48]
        self._clean = self.replayed = None
        self._replay()

    # --- places -----------------------------------------------------------------

    def _byte(self, fsblock):
        """A packed block number as a byte offset, or None."""
        ag = fsblock >> self.agblklog
        block = fsblock & (1 << self.agblklog) - 1
        if ag >= self.agcount or block >= self.agblocks:
            return None
        return (ag * self.agblocks + block) * self.block_size

    def _sum_ok(self, data, at, offset):
        """Whether a structure read from `offset`, with its checksum at `at`,
        is as it was written. What the log still had to say about one was
        logged without a new checksum."""
        if not self.v5 or len(data) < at + 4 or \
                self.source is not self.disk and self.source.touches(
                    offset, len(data)):
            return True
        want, = struct.unpack_from("<I", data, at)
        return crc32c(bytes(data[:at]) + b"\0\0\0\0"
                      + bytes(data[at + 4:])) == want

    def _live(self, ino):
        return ino.known and not (ino.freed or ino.logged)

    def _note(self, text, ino, where=""):
        self.damage.add(text, "inode %d%s" % (ino.num, where),
                        "xfs:%d" % ino.num)
        if text in (BAD_MAP, OUTSIDE):
            ino.unmapped = True

    def _named_inode(self, num):
        """The inode of a name that is there, with any damage noted."""
        ino = self.inode(num)
        if num not in self._told:
            self._told.add(num)
            if ino is None or ino.freed:
                self.damage.add(BAD_INODE, "inode %d" % num,
                                "xfs:%d" % (num if ino else -num))
            elif not self._sum_ok(ino.raw, 100, ino.table_offset):
                self._note(WRONG_INODE, ino)
        return ino

    def _read_block(self, fsblock, count=1):
        at = self._byte(fsblock)
        return self.source.read_at(at, count * self.block_size) \
            if at is not None else b""

    def inode_offset(self, num):
        if num <= 0:
            return None
        at = self._byte(num >> self.inopblog)
        return None if at is None else at + self.inode_size * (
            num & (1 << self.inopblog) - 1)

    @property
    def gone(self):
        """What the log still has of deleted files."""
        if self._gone is None:
            with self._lock:
                if self._gone is None:
                    self._gone = History(self)
        return self._gone

    def log(self):
        """The volume's log as it is on disk, or None."""
        start = self._byte(self.logstart) if self.logstart else None
        if start is None or not self.logblocks:
            return None                 # it is on another device, or lost
        log = xlog.Log(self, start, self.logblocks * self.block_size // 512)
        log.source = self.disk
        return log

    def form(self, num, raw, known):
        """An inode as the log has it. `known` is whether its block list or
        content is there too."""
        ino = Inode(self, num, raw, self.inode_offset(num))
        ino.known = known
        return ino

    def listed(self, ino):
        """Whether all of a deleted file's block list is still there. The
        blocks of a large one can have been used again."""
        if ino.format not in (EXTENTS, BTREE):
            return True
        ext = self._map(ino.fork, ino.format, ino.nextents)
        return len(ext) == ino.nextents and all(
            n and None not in (self._byte(b), self._byte(b + n - 1))
            for _, b, n, _ in ext)

    def names_in(self, ino):
        return [row for row in self._names(ino)[0]
                if row[0] not in (b".", b"..")]

    def inode(self, num):
        """The inode, or None. One that has been freed is given as it is."""
        if num >= LOGGED:
            files, at = self.gone.files, num - LOGGED
            return files[at] if at < len(files) else None
        if num not in self._inodes:
            at, got = self.inode_offset(num), None
            if at is not None:
                raw = self.source.read_at(at, self.inode_size)
                if len(raw) == self.inode_size and raw[:2] == b"IN" and \
                        1 <= raw[4] <= 3:
                    got = Inode(self, num, raw, at)
            self._inodes[num] = got
        return self._inodes[num]

    # --- extents ----------------------------------------------------------------

    def _records(self, data, count):
        """[(offset in file, block, blocks, never written)]"""
        out = []
        for i in range(min(count, len(data) // 16)):
            hi, lo = struct.unpack_from(">QQ", data, i * 16)
            out.append((hi >> 9 & (1 << 54) - 1,
                        (hi & 0x1FF) << 43 | lo >> 21,
                        lo & (1 << 21) - 1, bool(hi >> 63)))
        return out

    def _map(self, fork, fmt, count, ino=None, text=None):
        """The extents of a fork. `ino` is given for a file that is there,
        whose damage is worth telling, and `text` says what it costs."""
        out = self._map_records(fork, fmt, count, ino, text)
        if ino is not None and fmt in (EXTENTS, BTREE) and len(out) != count:
            self._note(text, ino)
        return out

    def _map_records(self, fork, fmt, count, ino, text):
        if fmt == EXTENTS:
            return self._records(fork, count)
        if fmt != BTREE or len(fork) < 4:
            return []
        level, n = struct.unpack_from(">HH", fork, 0)
        most = (len(fork) - 4) // 16
        todo = [(level - 1, p) for p in struct.unpack_from(
            ">%dQ" % min(n, most), fork, 4 + most * 8)]
        head = 72 if self.v5 else 24
        most = (self.block_size - head) // 16
        out, seen = [], set()
        while todo:
            level, at = todo.pop()
            # No block of the tree is read twice, and each level down is one
            # less: a damaged tree cannot lead round in circles.
            if at in seen or level < 0:
                continue
            seen.add(at)
            b = self._read_block(at)
            if len(b) < self.block_size or \
                    b[:4] != (b"BMA3" if self.v5 else b"BMAP"):
                continue
            got, n = struct.unpack_from(">HH", b, 4)
            if got != level:
                continue
            if ino is not None and not self._sum_ok(b, 64, self._byte(at)):
                self._note(WRONG_MAP if text == BAD_MAP else text, ino)
            if level:
                todo += [(level - 1, p) for p in struct.unpack_from(
                    ">%dQ" % min(n, most), b, head + most * 8)]
            else:
                out += self._records(b[head:], n)
        return out

    def _hole(self, logical, count):
        return {"offset": 0, "length": count * self.block_size, "block": 0,
                "blocks": count, "logical": logical, "sparse": True,
                "initialised": True}

    def _run(self, logical, block, count, unwritten):
        at = self._byte(block)
        if at is None:
            return self._hole(logical, count)
        return {"offset": at, "length": count * self.block_size,
                "block": at // self.block_size, "blocks": count,
                "logical": logical, "sparse": False,
                "initialised": not unwritten}

    def runs(self, ino):
        """Where the file's content is, holes included, end to end."""
        if ino.freed:
            ext = self._left_extents(ino)
            size = sum(e[2] for e in ext) and \
                (ext[-1][0] + ext[-1][2]) * self.block_size
        elif not ino.known or ino.format not in (EXTENTS, BTREE) or \
                ino.flags & REALTIME and ino.kind == "file":
            return []
        else:
            live = self._live(ino)
            ext = sorted(self._map(
                ino.fork, ino.format, ino.nextents, ino if live else None,
                BAD_FOLDER_MAP if ino.is_dir else BAD_MAP))
            size = ino.size
            if live and any(None in (self._byte(b), self._byte(b + n - 1))
                            for _at, b, n, _u in ext if n):
                self._note(OUTSIDE, ino)
        blocks = -(-size // self.block_size)
        out, at = [], 0
        for logical, block, count, unwritten in ext:
            if logical < at or not count:
                continue                # overlaps: a damaged map
            if logical > at:
                out.append(self._hole(at, logical - at))
            out.append(self._run(logical, block, count, unwritten))
            at = logical + count
        if blocks > at:
            out.append(self._hole(at, blocks - at))
        left = size
        for r in out:
            r["used"] = max(0, min(r["length"], left))
            left -= r["length"]
            if ino.unmapped and r["sparse"]:
                r["unknown"] = True     # a hole, or what the map has lost
        return out

    def _left_extents(self, ino):
        """The block list left in a freed inode. The inode no longer says how
        long it was, so it ends where the records stop making sense."""
        out, at = [], 0
        for rec in self._records(ino.raw[176 if ino.version >= 3 else 100:],
                                 1 << 16):
            logical, block, count, _ = rec
            start, end = self._byte(block), self._byte(block + count - 1)
            if not count or not block or logical < at or None in (start, end) \
                    or logical > 1 << 40:
                break
            out.append(rec)
            at = logical + count
        return out

    # --- content ----------------------------------------------------------------

    def _target(self, ino):
        """Where a symbolic link points."""
        if ino.format == LOCAL:
            return bytes(ino.fork[:ino.size])
        out = b""
        for r in self.runs(ino):
            if r["sparse"]:
                continue
            for at in range(0, r["length"], self.block_size):
                b = self.source.read_at(r["offset"] + at, self.block_size)
                if self.v5:
                    good = b[:4] == b"XSLM"
                    if self._live(ino) and not (good and self._sum_ok(
                            b, 12, r["offset"] + at)):
                        self._note(BAD_LINK, ino)
                    if not good:
                        return out[:ino.size]
                    b = b[56:56 + struct.unpack_from(">I", b, 8)[0]]
                out += b
                if len(out) >= ino.size:
                    return out[:ino.size]
        return out[:ino.size]

    def _size(self, ino):
        if ino.freed:
            runs = self.runs(ino)
            return sum(r["length"] for r in runs)
        return 0 if ino.is_dir else ino.size

    def _for(self, entry, stream):
        if stream:
            raise UnsupportedStream("XFS", stream)
        node = entry["inode"]
        return self.inode(node) if node > 0 else None

    def _refuse(self, ino):
        if not ino.known and (ino.size or ino.nextents):
            raise ValueError("This file was deleted, and where its content "
                             "was is not known.")
        if ino.flags & REALTIME and ino.kind == "file":
            raise ValueError("This file's content is on the volume's "
                             "real-time device, which is not in this image.")

    def read_file(self, entry, max_bytes=None, stream=""):
        ino = self._for(entry, stream)
        if ino is None:
            return no_record(entry)
        size = self._size(ino)
        return self.read_range(entry, 0, size if max_bytes is None
                               else min(size, max_bytes))

    def read_range(self, entry, off, length, stream=""):
        ino = self._for(entry, stream)
        if ino is None:
            return no_record(entry)
        self._refuse(ino)
        if ino.kind == "symlink":
            target = self._target(ino)
            if not target and ino.size and self._live(ino):
                raise ValueError(BAD_LINK)
            return target[off:off + length]
        if ino.format == LOCAL:
            return b"" if ino.is_dir or ino.freed \
                else bytes(ino.fork[:ino.size][off:off + length])
        return read_runs(self.source, self.runs(ino), off,
                         min(length, max(0, self._size(ino) - off)))

    # --- folders ----------------------------------------------------------------

    def _dir_blocks(self, ino):
        """(where, content) of each block of a folder's data, in order."""
        size = self.dir_block
        runs = [r for r in self.runs(ino) if not r["sparse"]
                and r["logical"] * self.block_size < LEAF_OFFSET]
        if size == self.block_size:
            for r in runs:
                for at in range(0, r["length"], size):
                    yield r["offset"] + at, self.source.read_at(
                        r["offset"] + at, size)
            return
        parts = {}
        for r in runs:
            for i in range(r["blocks"]):
                where = (r["logical"] + i) * self.block_size
                parts.setdefault(where // size, {})[where % size] = \
                    r["offset"] + i * self.block_size
        for n in sorted(parts):
            yield parts[n].get(0, 0), b"".join(
                self.source.read_at(parts[n][at], self.block_size)
                if at in parts[n] else bytes(self.block_size)
                for at in range(0, size, self.block_size))

    def _names(self, ino):
        """[(name, inode, type)] that a folder has, and the same of what is
        left of names it had."""
        live, left, told = [], [], self._live(ino)
        if ino.format == LOCAL:
            f = ino.fork[:ino.size]
            if len(f) < 6:
                if told:
                    self._note(BAD_FOLDER, ino)
                return live, left
            wide = 8 if f[1] else 4
            at, tail = 2 + wide, (1 if self.ftype else 0) + wide
            for _ in range(f[0]):
                if at + 3 > len(f) or at + 3 + f[at] + tail > len(f):
                    if told:
                        self._note(BAD_FOLDER, ino)
                    break
                end = at + 3 + f[at]
                kind = f[end] if self.ftype else 0
                live.append((bytes(f[at + 3:end]), int.from_bytes(
                    f[end + tail - wide:end + tail], "big"), kind))
                at = end + tail
            return live, left
        some = False
        for place, b in self._dir_blocks(ino):
            some, magic, end = True, b[:4], len(b)
            where = ", block at byte %d" % place
            if told and magic in (b"XDB3", b"XDD3") and \
                    not self._sum_ok(b, 4, place):
                self._note(WRONG_FOLDER, ino, where)
            if magic in (b"XD2B", b"XDB3"):
                end -= 8 + 8 * struct.unpack_from(">I", b, end - 8)[0]
            elif magic not in (b"XD2D", b"XDD3"):
                if told:
                    self._note(BAD_FOLDER, ino, where)
                continue
            at = 64 if magic in (b"XDB3", b"XDD3") else 16
            # The blocks of a deleted folder can be another's now. Only some
            # say whose they are.
            if ino.logged and ino.num != (
                    struct.unpack_from(">Q", b, 40)[0] if at == 64 else
                    struct.unpack_from(">Q", b, 16)[0] if magic == b"XD2B"
                    else None):
                continue
            while at + 12 <= end:
                if b[at:at + 2] == b"\xff\xff":
                    size, = struct.unpack_from(">H", b, at + 2)
                    if size < 8 or size % 8 or at + size > end:
                        if told:
                            self._note(BAD_FOLDER, ino, where)
                        break
                    self._left_names(b, at, at + size, ino, left)
                else:
                    num, n = struct.unpack_from(">QB", b, at)
                    size = self._entry_size(n)
                    if not n or at + size > end:
                        if told:
                            self._note(BAD_FOLDER, ino, where)
                        break
                    live.append((b[at + 9:at + 9 + n], num,
                                 b[at + 9 + n] if self.ftype else 0))
                at += size
        if told and not some:
            self._note(BAD_FOLDER_MAP, ino)
        return live, left

    def _tail_names(self, ino):
        """Names behind the end of a folder that is kept in its inode. Only
        what was at the end of a longer form is there, and the first of it
        can be cut, so each has to be right in all its parts. A new folder
        does not clear what the one before it left in the inode."""
        if not (ino.freed or ino.is_dir and ino.format == LOCAL) or \
                self.gone.since_made(ino.num, ino.generation - ino.freed
                                     & 0xFFFFFFFF):
            return []
        out, at = [], 6 if ino.freed else ino.size
        base = 176 if ino.version >= 3 else 100
        f = ino.fork if not ino.freed else ino.raw[base:]
        first = 96 if self.v5 else 48   # after "." and ".." in a block
        while at + 8 < len(f):
            n = f[at]
            end = at + 3 + n
            name, place = bytes(f[at + 3:end]), f[at + 1] << 8 | f[at + 2]
            kind = f[end] if self.ftype and end < len(f) else 0
            if n and place >= first and not place % 8 and min(
                    name or b"\0") >= 32 and b"/" not in name and (
                        not self.ftype or kind in TYPES):
                end += 1 if self.ftype else 0
                for wide in (4, 8):
                    num = int.from_bytes(f[end:end + wide], "big")
                    if end + wide <= len(f) and num and \
                            self.inode(num) is not None:
                        out.append((name, num, kind))
                        at = end + wide
                        break
                else:
                    at += 1
            else:
                at += 1
        return out

    def _entry_size(self, n):
        return 9 + n + (1 if self.ftype else 0) + 2 + 7 & ~7

    def _left_names(self, b, at, end, ino, out):
        """Names in the unused part of a folder's block. Freeing an entry
        writes over the top half of its inode number and nothing else; that
        half is the same as the folder's own on all but huge volumes."""
        last = at
        while at + 16 <= end:
            n = b[at + 8]
            size = self._entry_size(n)
            name = b[at + 9:at + 9 + n]
            num = (ino.num >> 32 << 32) | struct.unpack_from(">I", b, at + 4)[0]
            kind = b[at + 9 + n] if self.ftype and at + 9 + n < end else 0
            if n and at + size <= end and num and min(name) >= 32 and \
                    b"/" not in name and (not self.ftype or kind in TYPES) \
                    and struct.unpack_from(">H", b, at + size - 2)[0] in (
                        at, last):
                out.append((name, num, kind))
                at += size
            else:
                at += 8

    def listdir(self, node=None, path="/"):
        ino = self.inode(self.root_node if node is None else node) \
            if node is None or node > 0 else None
        if node in (None, self.root_node):      # named by nothing
            self._named_inode(self.root_node)
        if ino is None or not (ino.is_dir or ino.freed):
            return []
        out, here = [], set()
        live, left = self._names(ino)
        left += self._tail_names(ino)
        if ino.logged:                  # all of it went with the folder
            live, left = [], live + left
        for name, num, kind in live:
            if name in (b".", b".."):
                continue
            here.add(num)
            child = self._named_inode(num) if not (
                ino.freed or ino.logged) else self.inode(num)
            if child is None or child.freed:
                # The name is there and its inode is not: a damaged volume,
                # or one whose log was not replayed.
                out.append(self._entry(name, num, kind, None, path))
                continue
            out.append(self._entry(name, num, kind, child, path))
        told, key = set(), (ino.num, ino.generation - ino.freed & 0xFFFFFFFF)
        for g in self.gone.names.get(key, ()):
            told.add((g.name, g.num))
            child = self.inode(g.num) if g.node is None else \
                self.inode(g.node)
            if g.node is None and (child is None or not child.freed or
                                   child.generation - 1 & 0xFFFFFFFF
                                   != g.generation):
                child = None            # the inode is another file's now
            e = self._entry(g.name, g.num, g.kind, child, path, g.node)
            e["deleted_at"] = g.when
            e["deleted"] = True
            out.append(e)
        for name, num, kind in dict.fromkeys(left):
            if num in here or name in (b".", b"..") or (name, num) in told:
                continue                # renamed in this folder
            child, was = self.inode(num), None
            if child is not None and child.freed:
                was = self.gone.freed_as(child)
                other = self.gone.named(num, child.generation - 1
                                        & 0xFFFFFFFF) if was else ()
                if other and (key, name) not in other or was and kind and \
                        TYPES.get(kind) != self.inode(was).kind:
                    child = was = None  # a later file had the inode last
                elif was:
                    child = self.inode(was)
            else:
                child = None
            e = self._entry(name, num, kind, child, path, was)
            e["deleted"] = True
            out.append(e)
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower(),
                                e["deleted"]))
        return out

    def _entry(self, name, num, kind, child, path, was=None):
        """`child` is None when only the name is known. The entry's node is
        then negative: opening it must not show the file that has the
        number now. `was` is the node of a file as the log has it."""
        name = name.decode("utf-8", "replace")
        known = child is not None and not child.freed
        kind = child.kind if known else TYPES.get(kind, "")
        node = was or (num if child is not None else -num)
        return {
            "name": name, "path": path.rstrip("/") + "/" + name,
            "inode": node, "number": num, "is_dir": kind == "dir",
            "deleted": False, "type": kind,
            "size": self._size(child) if child is not None
            and kind != "dir" else 0,
            "mode": statmod.filemode(child.mode) if known else None,
            "uid": child.uid if child is not None else None,
            "gid": child.gid if child is not None else None,
            "links": child.links if known else None,
            "created": child.crtime if child is not None else None,
            "modified": child.mtime if child is not None else None,
            "accessed": child.atime if child is not None else None,
            "changed": child.ctime if child is not None else None,
            "deleted_at": None if child is None else child.ctime
            if child.freed else child.deleted,
            "system": False, "id": "xfs:%d" % node,
        }

    # --- attributes -------------------------------------------------------------

    def xattrs(self, ino, cap=XATTR_VALUE_CAP):
        """[(name, value up to `cap` bytes, whole size)]"""
        if not ino.attr_fork or ino.freed:
            return []
        out = []

        def add(flags, name, value, size):
            if flags & 0x88:            # half written, or a parent pointer
                return
            space = "trusted." if flags & 2 else \
                "security." if flags & 4 else "user."
            out.append((space + name.decode("utf-8", "replace"),
                        bytes(value[:cap]), size))

        if ino.aformat == LOCAL:
            f, at = ino.attr_fork, 4
            for _ in range(f[2] if len(f) > 4 else 0):
                if at + 3 > len(f):
                    break
                n, v, flags = f[at], f[at + 1], f[at + 2]
                if at + 3 + n + v > len(f):
                    break
                add(flags, f[at + 3:at + 3 + n],
                    f[at + 3 + n:at + 3 + n + v], v)
                at += 3 + n + v
            return out
        place = {}
        told = ino if self._live(ino) else None
        for logical, block, count, _ in self._map(
                ino.attr_fork, ino.aformat, ino.nattr, told, BAD_XATTR):
            for i in range(min(count, XATTR_BLOCKS)):
                place[logical + i] = block + i
        head = 56 if self.v5 else 12

        def read(n):
            return self._read_block(place[n]) if n in place else b""

        # Down the left side of the tree, then along its leaves.
        at, seen = 0, set()
        while at in place and at not in seen:
            seen.add(at)
            b = read(at)
            if len(b) < self.block_size:
                break
            magic, = struct.unpack_from(">H", b, 8)
            if told and (magic not in (0xFEBE, 0x3EBE, 0xFBEE, 0x3BEE) or
                         not self._sum_ok(b, 12, self._byte(place[at]))):
                self._note(BAD_XATTR, ino)
            if magic in (0xFEBE, 0x3EBE):
                at, = struct.unpack_from(">I", b, (64 if self.v5 else 16) + 4)
                continue
            if magic not in (0xFBEE, 0x3BEE):
                break
            count, = struct.unpack_from(">H", b, head)
            first = 80 if self.v5 else 32
            for i in range(min(count, (len(b) - first) // 8)):
                where, flags = struct.unpack_from(">HB", b, first + i * 8 + 4)
                if where + 9 > len(b):
                    continue
                if flags & 1:
                    v, n = struct.unpack_from(">HB", b, where)
                    name = b[where + 3:where + 3 + n]
                    add(flags, name, b[where + 3 + n:where + 3 + n + v], v)
                else:
                    block, v, n = struct.unpack_from(">IIB", b, where)
                    add(flags, b[where + 9:where + 9 + n],
                        self._remote(read, block, min(v, cap)), v)
            at, = struct.unpack_from(">I", b, 0)
            if not at:
                break
        return out

    def _remote(self, read, block, size):
        """An attribute's value kept in blocks of its own."""
        out = b""
        while len(out) < size:
            b = read(block)
            if self.v5:
                if b[:4] != b"XARM":
                    break
                b = b[56:]
            if not b:
                break
            out += b
            block += 1
        return out[:size]

    # --- details ----------------------------------------------------------------

    def stat(self, entry):
        node = entry["inode"]
        info = {"filesystem": self.name, "cluster_size": self.block_size,
                "inode": abs(node)}
        ino = self.inode(node) if node > 0 else None
        if ino is None:
            info["recovery"] = (
                "Only the name is left. Inode %d belongs to another file "
                "now, or to this one if it was moved to another folder. In a "
                "small folder the name can also be from an earlier folder "
                "that had the same inode." % -node if entry.get("deleted")
                else "The folder has this name, and inode %d is empty or "
                "damaged." % abs(node))
            return info
        info.update(inode_offset=ino.table_offset, uid=ino.uid, gid=ino.gid,
                    flags="0x%04X" % ino.flags, generation=ino.generation)
        runs = self.runs(ino)
        if ino.freed:
            info["mapping"] = "extents"
            info["recovery"] = (
                "The name was left in the unused part of the folder. Its "
                "inode is free and says neither what kind of file it was nor "
                "how long, only its owner and when it was freed. If the inode "
                "was used more than once, this is its last use, which may be "
                "another file's.")
            if runs:
                info["runs"] = runs
                info["recovery"] += (
                    " The inode still lists the blocks the file was in. The "
                    "size shown is that of those blocks: the file ended "
                    "somewhere in the last one. They may have been used "
                    "again, so verify the content before relying on it.")
            return info
        if ino.logged:
            info["recovery"] = (
                "Deleted, and still in the volume's log as it was before: "
                "its size, owner, permissions and times are from there. ")
            if not ino.sure:
                info["recovery"] += (
                    "The log does not have its name or that of a folder it "
                    "was in. If the inode was used more than once, this is "
                    "its last use, which may be another file's. ")
            if not ino.known:
                info["recovery"] += (
                    "Where its content was is not known, so it cannot be "
                    "shown.")
            elif ino.kind == "file" and runs:
                info["recovery"] += (
                    "The blocks it was in are known, and may have been used "
                    "again, so verify the content before relying on it.")
        info.update(mode=statmod.filemode(ino.mode), links=ino.links,
                    mapping={LOCAL: "inline", EXTENTS: "extents",
                             BTREE: "extent tree"}.get(ino.format, "none"))
        attrs = self.xattrs(ino)
        if attrs:
            info["xattrs"] = [
                {"name": n, "size": size, "truncated": size > len(v),
                 "value": base64.b64encode(v).decode("ascii")}
                for n, v, size in attrs]
        notes = []
        if ino.flags & REALTIME and ino.kind == "file":
            notes.append("The content is on the volume's real-time device, "
                         "which is not in this image.")
        if ino.reflink:
            notes.append("Some of these blocks may be shared with a copy of "
                         "the file (reflink).")
        if runs:
            info["runs"] = runs
            tail, last = ino.size % self.block_size, runs[-1]
            size = sum(r["length"] for r in runs)
            if tail and ino.kind == "file" and not last["sparse"] and \
                    size - ino.size < self.block_size:
                info["slack"] = {
                    "offset": last["offset"] + last["length"]
                    - (self.block_size - tail),
                    "length": self.block_size - tail}
            if any(not r["initialised"] for r in runs):
                notes.append("Some of the space was set aside and never "
                             "written. It reads as zeros, and may still hold "
                             "earlier content on disk.")
        if notes:
            info["note"] = " ".join(notes)
        return info

    def clean(self):
        """Whether the volume was unmounted cleanly: the last thing in its
        log is then the record that says so. None if that cannot be told."""
        return self._clean

    def _replay(self):
        """Reads the volume as it is once its log is replayed, if there is
        anything in it that was not written to its place."""
        start = self._byte(self.logstart) if self.logstart else None
        if start is None:
            return                      # the log is on another device
        log = xlog.Log(self, start, self.logblocks * self.block_size // 512)
        last = log.last()
        if last is None:
            # A log that was used, and no sound record at its end.
            if self.source.read_at(start, 4) == xlog.MAGIC:
                self._clean = False
            return
        self._clean = log.is_unmount(last)
        if not self._clean:
            try:
                self.source, self.replayed = log.replay(last)
            except (ValueError, struct.error):
                pass

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        feats = [name for bit, name in (
            (FTYPE, "ftype"), (2, "sparse inodes"), (BIGTIME, "bigtime"),
            (0x20, "nrext64"), (0x80, "parent pointers"))
            if self.incompat & bit]
        return {
            "type": self.name, "version": self.version, "label": self.label,
            "uuid": self.uuid, "block_size": self.block_size,
            "cluster_size": self.block_size, "blocks": self.blocks_count,
            "inodes": self.inodes_count, "inode_size": self.inode_size,
            "groups": self.agcount, "features": feats,
            "realtime": bool(self.rblocks), "clean": self.clean(),
            "log_replayed": self.replayed,
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        out, seen, stack = [], {self.root_node}, [self.root_node]
        while stack:
            ino = self.inode(stack.pop())
            if ino is None or not ino.is_dir:
                continue
            for name, num, _ in self._names(ino)[0]:
                child = self.inode(num)
                if name in (b".", b"..") or child is None or num in seen:
                    continue
                seen.add(num)
                if child.is_dir:
                    stack.append(num)
                elif child.kind == "file":
                    out += [(r["offset"], r["offset"] + r["length"])
                            for r in self.runs(child) if not r["sparse"]]
        return out
