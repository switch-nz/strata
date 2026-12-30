"""Files on ext volumes that no folder names any more.

A deleted file is listed in its folder when that folder, or an older copy of it
in the journal, still has the name. When the folder is gone as well, the file's
inode can still be there: on disk as its deletion left it, or in the journal as
it was before. So the inode tables are gone through for inodes that nothing
lists, and so are the journal's copies of them. A file whose folder is damaged
is found the same way; its inode says that it is in use."""

import bisect
import struct
import threading

from . import extgone, fatlost

NAME = fatlost.NAME
NODE = fatlost.NODE             # no inode number: the folder made for these
EMPTY_NODE = NODE - 1
EMPTY_NAME = "Nothing left but the inode"
NOTE = ("This folder is not on the volume. It lists the files and folders whose "
        "inode is still there, or was in the journal, and that no folder names "
        "any more. Their names are not known. Most were deleted together with "
        "their folder. One that is in use has lost its name through damage.")
EMPTY_NOTE = ("This folder is not on the volume. It lists the deleted inodes "
              "that no folder names and that no longer say where their content "
              "was, nor how long it was: ext3 and ext4 clear that when a file "
              "is deleted. Their times, owner and mode are what is left.")
CUT_NOTE = " There are more than are listed: only the first %d are."
LOST = ("No folder names this file any more, so its name is not known, and "
        "where it was is not either. ")
IN_USE = ("No folder names this file, though its inode says that it is in use. "
          "The folder that did is damaged, or its name was lost in another way.")
ANOTHERS = ("What this folder held is not known: the block where its names were "
            "is that of folder inode %d now.")
MOST = 200000
INODE_UNINIT, INODE_ZEROED, EA_INODE = 1, 4, 0x200000
READ = 1 << 20
PAST = 1 << 16          # read past the end that is said to be used, at a time


class Lost(object):
    """What Ext4FS has of this. It is looked for once the volume is walked or
    the folder is opened, as fatlost.Lost does."""
    _lost = None                # {node: 1 if something is left of it, or 0}
    lost_store = None           # (read, write) of what an earlier look found
    lost_pending = False        # whether it is being looked for
    lost_label = "Looking for files that nothing names"
    lost_detail = "One pass over the inode tables and the journal's copies."

    def _init_lost(self):
        self._lost_lock = threading.Lock()

    def find_lost(self, progress=None):
        with self._lost_lock:
            if self._lost is None:
                kept = self.lost_store[0]() if self.lost_store else None
                if kept is None:
                    kept = sorted(_find(self, progress).items())
                    if self.lost_store:
                        self.lost_store[1](kept)
                self._lost = dict(kept)
            return self._lost

    def _lost_entry(self, name, path, node):
        return {
            "name": name, "path": path.rstrip("/") + "/" + name,
            "inode": node, "number": None, "is_dir": True, "deleted": False,
            "size": 0, "mode": "", "uid": None, "gid": None, "links": None,
            "created": None, "modified": None, "accessed": None,
            "changed": None, "deleted_at": None, "inline": False,
            "type": "dir", "system": False, "made": True,
            "id": "lost:%d" % node}

    def _lost_top(self, path):
        """The folder made for them, in the volume's top folder."""
        return [self._lost_entry(NAME, path, NODE)] \
            if self._lost or self._lost is None and self.lost_pending \
            else []

    def _lost_list(self, node, path):
        """What is in the two folders that are made."""
        lost = self.find_lost() if self._lost is None else self._lost
        some = 0 if node == EMPTY_NODE else 1
        out = []
        if some and not all(lost.values()):
            out.append(self._lost_entry(EMPTY_NAME, path, EMPTY_NODE))
        for n in [n for n, has in lost.items() if has == some][:MOST]:
            ino = self.inode(n)
            if ino is None:
                continue
            e = self._entry(ino, n, _name(self, n, ino), 0, path)
            e["type"] = "dir" if ino.is_dir else ""
            e["unnamed"] = True
            file = _file(self, n)
            if ino.deleted:
                stamp = file.dtime if file else ino.dtime
                # Until it is freed, the number of the next one is there.
                if stamp > self.inodes_count:
                    e["deleted_at"] = self._stamp(stamp)
            out.append(e)
        return out

    def _lost_stat(self, node):
        lost = self._lost or {}
        text, some = (EMPTY_NOTE, 0) if node == EMPTY_NODE else (NOTE, 1)
        if sum(1 for has in lost.values() if has == some) > MOST:
            text += CUT_NOTE % MOST
        return {"filesystem": self.name, "note": text}


def _name(fs, node, ino):
    where = node >> 32
    if not where:
        return "inode %d" % ino.num
    if where == extgone.ON_DISK:
        return "inode %d, before the journal's changes" % ino.num
    return "inode %d, transaction %d" % (ino.num, ino.origin["sequence"])


def _file(fs, node):
    """What the journal says of a file, by the node of its best copy."""
    num, where = extgone.split(node)
    if not where:
        return None
    return next((f for f in fs.gone._history(num)[1]
                 if f.best and f.best[1] == where), None)


def _key(fs, node):
    """What tells a file from another that had its inode number."""
    ino = fs.inode(node)
    return None if ino is None else (ino.num, ino.generation, ino.is_dir)


def _named(fs, progress):
    """The numbers of the inodes in use that folders list, and what tells the
    deleted files apart that they do."""
    named, seen, stack = {2}, {2}, [(2, "/")]
    while stack:
        if progress is not None:
            progress(0)
        for e in fs.listdir(*stack.pop()):
            n = e["inode"]
            if e.get("made") or e.get("name_only"):
                continue
            named.add(n if not n >> 32 and not e["deleted"] else _key(fs, n))
            if e["is_dir"] and n not in seen:
                seen.add(n)
                stack.append((n, e["path"]))
    return named


def _tables(fs):
    """(first inode number, bytes) of the used parts of the inode tables."""
    raw = fs._descriptor_bytes()
    counted = fs.feature_ro & 0x410     # the unused end is counted
    for g, gd in enumerate(fs._group_descriptors()):
        d = raw[g * fs.desc_size:(g + 1) * fs.desc_size]
        many = fs.inodes_per_group
        if counted and len(d) >= 32 and fs._descriptor_ok(g, d):
            unused, = struct.unpack_from("<H", d, 28)
            if fs.desc_size >= 64:
                unused |= struct.unpack_from("<H", d, 50)[0] << 16
            many = 0 if d[18] & INODE_UNINIT else many - min(many, unused)
        at, size = gd["inode_table"] * fs.block_size, fs.inode_size
        step = max(1, READ // size)
        for n in range(0, many, step):
            yield g * fs.inodes_per_group + n + 1, fs.source.read_at(
                at + n * size, min(step, many - n) * size)
        # e2fsck counts the inodes that were deleted at the end as never
        # used. They are still there, until a piece with none.
        if not counted or len(d) < 32 or not d[18] & INODE_ZEROED:
            continue
        for n in range(many, fs.inodes_per_group, PAST // size):
            raw_past = fs.source.read_at(
                at + n * size, min(PAST // size, fs.inodes_per_group - n) * size)
            if not any(raw_past):
                break
            yield g * fs.inodes_per_group + n + 1, raw_past


def _candidates(fs, named, progress):
    """{what tells the file apart: its node} of the inodes nothing lists."""
    out, size = {}, fs.inode_size
    special = {fs.journal_inum, fs.orphan_file}
    total = max(1, fs.inodes_count)
    for first, raw in _tables(fs):
        if progress is not None:
            progress(first / total)
        for i in range(0, len(raw) - 127, size):
            if raw[i:i + 2] == b"\0\0":
                continue
            num = first + i // size
            if num < fs.first_ino or num in named or num in special:
                continue
            mode, = struct.unpack_from("<H", raw, i)
            dtime, = struct.unpack_from("<I", raw, i + 20)
            links, = struct.unpack_from("<H", raw, i + 26)
            flags, = struct.unpack_from("<I", raw, i + 32)
            gen, = struct.unpack_from("<I", raw, i + 100)
            if mode & 0xF000 not in extgone.TYPES.values() \
                    or flags & EA_INODE:
                continue
            key = num, gen, mode & 0xF000 == 0x4000
            if (dtime or not links) and key in named:
                continue
            out[key] = num
    # Of the inodes in the journal, the last copy from when the file was there.
    gone = fs.gone
    if gone.journal.valid and size <= fs.block_size:
        blocks = set(gone.journal.block_index)
        if fs.overlay is not None:
            blocks.update(fs.overlay.blocks)
        blocks = sorted(blocks)
        per = fs.inodes_per_group
        for g, gd in enumerate(fs._group_descriptors()):
            start = gd["inode_table"]
            end = start - (-per * size // fs.block_size)
            for b in blocks[bisect.bisect_left(blocks, start):
                            bisect.bisect_left(blocks, end)]:
                for slot, (_, files) in gone._table(b).items():
                    num = g * per + (b - start) * (fs.block_size // size) \
                        + slot + 1
                    if num < fs.first_ino or num in special:
                        continue
                    for f in files:
                        key = num, f.gen, f.kind == extgone.S_IFDIR
                        if not f.best or key in named or f.kind not in \
                                extgone.TYPES.values():
                            continue
                        now = fs.inode(num)
                        if now is not None and not now.deleted and (
                                now.generation, now.is_dir) == key[1:]:
                            continue    # it is there
                        out[key] = num | f.best[1] << 32
    return out


def _find(fs, progress):
    found = _candidates(fs, _named(fs, progress), progress)
    # Folders bring the names of what is in them.
    inside = {}
    for key, node in found.items():
        if key[2]:
            inside[node] = {_key(fs, e["inode"])
                            for e in fs.listdir(node, "/")
                            if not e.get("name_only")} - {key, None}
    listed = set().union(*inside.values()) if inside else set()
    tops = [node for key, node in found.items()
            if not key[2] and key not in listed]
    tops += fatlost.tops(fs, inside, lambda n: [
        found[k] for k in inside[n] if k[2] and k in found])
    return {n: int(_left(fs, n, inside.get(n))) for n in tops}


def _left(fs, node, inside):
    """Whether anything of a file is left besides what its inode says."""
    ino = fs.inode(node)
    if ino is None:
        return False
    if inside or not ino.deleted:
        return True
    if ino.is_dir:
        return False
    return bool(ino.size and any(ino.block_area))
