"""ZFS file systems in a pool on one device, or one side of a mirror, read
from the layout in OpenZFS's own headers (include/sys/dsl_dir.h,
dsl_dataset.h, zfs_znode.h, sa_impl.h). The pool itself is in zpool.py.

A pool holds datasets: file systems, their snapshots, and volumes, which are
disks of their own. They are shown as one tree the way Linux shows them when
nothing about it was changed: a file system is a folder of its parent, and
its snapshots are in .zfs/snapshot. A volume is shown as a file.

Nothing is written over in place, and the pool keeps the way into its last 32
to 128 states. Deleted files, datasets and snapshots are found by going
through those, and older deleted files by searching free space (zfsfree.py). Space that was used again since is told by the checksums, so
what is read of a deleted file is what it held, or is refused.

Each dataset has its own object numbers, so a file is a dataset and an
object, packed here into one node number."""

import base64
import copy
import datetime
import stat as statmod
import struct
import threading

from ..text import t as _t
from .damage import no_record
from . import zfsacl, zfskeys, zfslog
from .streams import UnsupportedStream
from .zfsfree import Finder
from .zfslog import IN_LOG, Body
from .zpool import (CHECKSUM, COMPRESSION, OFF, START, Pointer, Pool,
                    Unreadable, detect, nvlist, on_top)

__all__ = ["ZfsFS", "detect"]

ZPL, ZVOL = 2, 3
OBJECT_BITS, NODE_BITS = 34, 53
ZFS_DIR, SNAPSHOT_DIR = (1 << OBJECT_BITS) - 1, (1 << OBJECT_BITS) - 2
XATTR_VALUE_CAP = 4096
MAX_DATASETS = 100000
# Nodes of deleted files are places in the list of them, under a dataset
# number that none can have.
KEY_FORMS = {zfskeys.RAW: "its 32-byte key file",
             zfskeys.HEX: "its key of 64 digits, or the file with it",
             zfskeys.PASSPHRASE: "its passphrase"}
GONE = (1 << NODE_BITS - OBJECT_BITS) - 1
GONE_BLOCKS, GONE_FILES = 50000, 500000
CHECK_BYTES = 256 << 20         # of a deleted file, to say if it is whole

TYPES = {1: "fifo", 2: "chardev", 4: "dir", 6: "blockdev", 8: "file",
         10: "symlink", 12: "socket"}
EPOCH = datetime.datetime(1970, 1, 1)


def _when(seconds):
    return _iso(struct.pack("<QQ", seconds & (1 << 63) - 1, 0))


def _iso(raw):
    sec, nsec = struct.unpack_from("<qQ", raw)
    if nsec >= 1000000000:
        nsec = 0
    try:
        return (EPOCH + datetime.timedelta(
            seconds=sec, microseconds=nsec // 1000)).isoformat() + "Z"
    except OverflowError:
        return None


BAD_BLOCKS = ("Blocks that cannot be read in any copy there is: %d so far. "
              "Files, folders or parts of them are missing here.")


class Dataset(object):
    def __init__(self, number, name, raw):
        """`raw` is what the pool has on it (dsl_dataset_phys)."""
        self.number, self.name = number, name
        (self.dir, self.previous) = struct.unpack_from("<QQ", raw)
        self.snapshots_at, = struct.unpack_from("<Q", raw, 32)
        when, self.txg = struct.unpack_from("<QQ", raw, 48)
        self.created = _when(when)
        self.referenced, = struct.unpack_from("<Q", raw, 72)
        self.guid, = struct.unpack_from("<Q", raw, 112)
        self.pointer = Pointer(raw[128:256])
        self.children = []
        self.snapshot_of = self.mountpoint = None
        self.encrypted, self.why = self.pointer.encrypted, None
        self.locked, self.record, self.mos = False, None, None
        self.kind, self.ready = None, False
        self.gone = None        # the place in the pool's states it is from
        self.log, self.folds = None, False
        self.objects = self.root = self.registry = self.layouts = None


class Inode(object):
    def __init__(self, dataset, num, dn, attrs):
        self.dataset, self.num, self.dnode = dataset, num, dn

        def number(name):
            raw = attrs.get(name, b"")
            return int.from_bytes(raw[:8], "little")
        self.mode, self.size = number("MODE") & 0xFFFF, number("SIZE")
        self.links, self.flags = number("LINKS"), number("FLAGS")
        self.uid, self.gid = number("UID"), number("GID")
        self.generation, self.xattr_dir = number("GEN"), number("XATTR")
        self.parent = number("PARENT")
        self.project = number("PROJID") if "PROJID" in attrs else None
        self.atime, self.mtime, self.ctime, self.crtime = (
            _iso(attrs[n]) if len(attrs.get(n, b"")) >= 16 else None
            for n in ("ATIME", "MTIME", "CTIME", "CRTIME"))
        self.link = attrs.get("SYMLINK")
        self.inline_xattrs = attrs.get("DXATTR", b"")
        self.acl = attrs.get("DACL_ACES")
        self.acl_count = number("DACL_COUNT")
        self.change = None              # what the log has about it
        self.kind = TYPES.get(self.mode >> 12 & 15, "")
        self.is_dir = self.kind == "dir"


class Gone(object):
    """What the pool's earlier states have that this one has not."""

    def __init__(self):
        self.files = []         # [(dataset as it was, object, name)]
        self.folders = {}       # (dataset, object, generation) -> [place]
        self.datasets = {}      # number of a dataset -> [those in it]
        self.snapshots = {}     # the same
        self.nameless, self.astray = set(), set()       # places in files
        self.read = self.searched = self.free = self.unplaced = 0
        self.full = False       # more was found than is kept
        self.newer = 0
        self.whole = True


class ZfsFS(object):
    name = "ZFS"

    def __init__(self, source, keyring=None):
        self.source = self.disk = source
        self._lock, self._searched = threading.RLock(), False
        self.keyring = keyring or zfskeys.Keyring()
        self.pool = p = Pool(source)
        self.datasets = {}
        top = self._dataset_tree(p.directory["root_dataset"])
        if top is None:
            raise ValueError("The ZFS pool's first dataset cannot be read.")
        self.top = top
        self.root_node = self._node(top.number, 0)
        self._open(top)
        self._gone = self._waiting = None

    # --- datasets -----------------------------------------------------------------

    def _bonus(self, number, size, mos=None):
        dn = self.pool.object(mos or self.pool.mos, number)
        if dn is None or len(dn.bonus) < size:
            raise ValueError("A ZFS dataset's record is damaged.")
        return dn

    def _dataset_tree(self, number):
        p, top, seen = self.pool, None, set()
        queue = [(number, p.name, p.name, None)]
        while queue and len(self.datasets) < MAX_DATASETS:
            number, name, own, parent = queue.pop()
            if number in seen:
                continue
            seen.add(number)
            try:
                dn = self._bonus(number, 96)
                (_, head, _, _, kids) = struct.unpack_from("<5Q", dn.bonus)
                props, = struct.unpack_from("<Q", dn.bonus, 80)
                d = Dataset(head, name, self._bonus(head, 256).bonus)
            except ValueError:
                p.damaged += 1
                continue
            if head >= GONE:
                continue                # no room for it in a node number
            d.own_name = own
            self.datasets[head] = d
            if parent is None:
                top = d
            else:
                parent.children.append(d)
            try:
                v = p.names(p.mos, props).get("mountpoint") if props else None
            except ValueError:
                v = None
            if isinstance(v, bytes):
                d.mountpoint = v.split(b"\0")[0].decode("utf-8", "replace")
            try:
                table = p.names(p.mos, kids) if kids else {}
            except ValueError:
                p.damaged += 1
                table = {}
            for child, n in sorted(table.items(), reverse=True):
                if not child.startswith("$") and isinstance(n, int):
                    queue.append((n, name + "/" + child, child, d))
        return top

    def snapshots(self, d):
        """[dataset] in the order they were taken."""
        if d.snapshot_of is not None or not d.snapshots_at:
            return []
        if getattr(d, "snapshots", None) is None:
            with self._lock:
                if getattr(d, "snapshots", None) is None:
                    d.snapshots = self._snapshots(d)
        return d.snapshots

    def _snapshots(self, d):
        out = []
        try:
            table = self.pool.names(self.pool.mos, d.snapshots_at)
        except ValueError:
            self.pool.damaged += 1
            table = {}
        for name, n in table.items():
            if not isinstance(n, int) or n >= GONE:
                continue
            try:
                s = Dataset(n, d.name + "@" + name,
                            self._bonus(n, 256).bonus)
            except ValueError:
                self.pool.damaged += 1
                continue
            s.own_name, s.snapshot_of = name, d
            out.append(s)
            self.datasets[n] = s
        return sorted(out, key=lambda s: (s.txg, s.number))

    def _dataset(self, number):
        d = self.datasets.get(number)
        if d is None:
            for x in list(self.datasets.values()):
                self.snapshots(x)
            d = self.datasets.get(number)
        if d is None and number < GONE:
            for x in (self.gone.datasets, self.gone.snapshots):
                for d in (d for ds in x.values() for d in ds):
                    if d.number == number:
                        return d
            return None
        return d

    def _open(self, d):
        """Reads what is needed to read a dataset's files. False when they
        cannot be: `why` then says so."""
        if not d.ready:
            with self._lock:            # the app asks for more than one thing
                if d.kind is None and not d.why:
                    self._open_now(d)
                    d.ready = True
        return not d.why

    def _open_now(self, d):
        p = self.pool
        try:
            if d.pointer.hole:
                raise ValueError("The dataset has nothing in it yet.")
            d.objects = p.object_set(d.pointer)
            d.kind = d.objects.kind
            if d.encrypted:
                self._unlock(d)
            if d.kind == ZVOL:
                size = p.names(d.objects, 2).get("size")
                d.size = size if isinstance(size, int) else 0
                self._replay(d)
                return
            if d.kind != ZPL:
                raise ValueError("The dataset is of a kind Strata does not "
                                 "read.")
            master = p.names(d.objects, 1)
            d.root, d.version = master["ROOT"], master.get("VERSION")
            d.folds = bool(master.get("casesensitivity"))
            d.registry, d.layouts = {}, {}
            if master.get("SA_ATTRS"):
                where = p.names(d.objects, master["SA_ATTRS"])
                for name, v in p.names(d.objects, where["REGISTRY"]).items():
                    d.registry[v & 0xFFFF] = (name.replace("ZPL_", "", 1),
                                              v >> 24 & 0xFFFF)
                for name, v in p.names(d.objects, where["LAYOUTS"]).items():
                    d.layouts[int(name)] = v if isinstance(v, list) else [v]
            self._replay(d)
        except (ValueError, KeyError, TypeError, struct.error) as exc:
            if isinstance(exc, (KeyError, TypeError, struct.error)):
                exc = "The dataset's own tables are damaged."
            d.why = str(exc)

    def _replay(self, d):
        """Does again, in memory, what only the dataset's log has."""
        if d.gone is None and d.snapshot_of is None and \
                not d.objects.log.hole:
            log = zfslog.Log(self, d)
            if log.count or log.astray or log.problem:
                d.log = log

    def _table(self, d, num):
        """The names in a folder, with what the log has changed."""
        if d.log is None:
            return self.pool.table(d.objects, num)
        there, c = d.log.names.get(num, {}), d.log.files.get(num)
        out = [(n, v) for n, v in there.items() if v is not None]
        if c is None or not c.new:
            out += [(n, v) for n, v in self.pool.table(d.objects, num)
                    if n not in there]
        return out

    def _unlock(self, d):
        """Reads an encrypted dataset's objects again, with its key."""
        p, mos = self.pool, d.mos or self.pool.mos
        d.locked = True
        try:
            d.record = zfskeys.Record(p.names(
                mos, p.names(mos, d.dir)[zfskeys.RECORD]))
        except (ValueError, KeyError, TypeError, struct.error):
            raise ValueError("This dataset is encrypted, and the record of "
                             "its key cannot be read, so it cannot be "
                             "unlocked.")
        key = self.keyring.key(d.record)
        if key is None:
            raise ValueError("This dataset is encrypted (%s). Its files can "
                             "be read when the volume is unlocked with %s." % (
                                 d.record.name, KEY_FORMS.get(
                                     d.record.form, "its key")))
        d.locked = False
        d.objects = p.object_set(d.pointer, key)

    def encryption(self):
        """[(dataset that others have their key from, its record, [dataset
        and those that do])]"""
        roots = {}
        for d in sorted((d for d in list(self.datasets.values())
                         if d.encrypted and d.snapshot_of is None),
                        key=lambda d: d.name):
            self._open(d)
            if d.record is not None:
                roots.setdefault(d.record.root, []).append(d)
        return [(ds[0], ds[0].record, ds) for ds in roots.values()]

    # --- nodes and files -----------------------------------------------------------

    @staticmethod
    def _node(dataset, num):
        if num >> OBJECT_BITS or dataset >> NODE_BITS - OBJECT_BITS:
            return None
        return dataset << OBJECT_BITS | num

    def _split(self, node):
        """(dataset, object). Object 0 stands for the dataset's top folder,
        which is there also when its files cannot be read."""
        if node >> OBJECT_BITS == GONE:
            at = node & (1 << OBJECT_BITS) - 1
            return self.gone.files[at][:2] if at < len(self.gone.files) \
                else (None, 0)
        d = self._dataset(node >> OBJECT_BITS)
        num = node & (1 << OBJECT_BITS) - 1
        if d is not None and not num and self._open(d) and d.kind == ZPL:
            num = d.root
        return d, num

    def inode(self, node):
        if node is None or node < 0:
            return None
        d, num = self._split(node)
        return self._inode(d, num) if d is not None and num and \
            num < SNAPSHOT_DIR and self._open(d) and d.kind == ZPL else None

    def _inode(self, d, num):
        change = d.log.files.get(num) if d.log is not None else None
        try:
            dn = None if change is not None and change.new else \
                self.pool.object(d.objects, num)
            if dn is None:
                if change is None or not change.new:
                    return None
                attrs = {}
            elif dn.bonus_kind == 17:
                attrs = self._old(dn)
                if "DACL_AT" in attrs:
                    # Too long for the record, so it has an object.
                    at, size = struct.unpack("<QQ", attrs["DACL_AT"])
                    try:
                        attrs["DACL_ACES"] = self._read(
                            self.pool.object(d.objects, at),
                            min(size, 65536), 0, 65536)
                    except (Unreadable, ValueError, struct.error):
                        self.pool.damaged += 1      # the file is still there
            else:
                attrs = self._attributes(d, dn.bonus)
                if dn.spill is not None and not dn.spill.hole:
                    attrs.update(self._attributes(
                        d, self.pool.meta(dn.spill)))
        except (Unreadable, ValueError, struct.error):
            self.pool.damaged += 1
            return None
        if change is not None:
            attrs.update(change.attrs)
            dn = change.body or dn
        ino = Inode(d, num, dn, attrs)
        ino.change = change
        if ino.kind == "symlink" and ino.link is None:
            ino.link = self._read(dn, ino.size, 0, 65536)
        return ino if ino.kind else None

    @staticmethod
    def _attributes(d, raw):
        """{name: value} from a block of system attributes."""
        if len(raw) < 8 or struct.unpack_from("<I", raw)[0] != 0x2F505A:
            return {}
        info, = struct.unpack_from("<H", raw, 4)
        at, lengths, out = (info >> 10) * 8, 6, {}
        for n in d.layouts.get(info & 0x3FF, ()):
            name, size = d.registry.get(n, ("", None))
            if size is None:
                break
            if not size:
                if lengths + 2 > len(raw):
                    break
                size, = struct.unpack_from("<H", raw, lengths)
                lengths += 2
            out[name] = bytes(raw[at:at + size])
            at += size + 7 & ~7
        return out

    @staticmethod
    def _old(dn):
        """The same from the fixed form of file systems before version 5."""
        raw = dn.bonus
        if len(raw) < 264:
            raise ValueError("A ZFS file's record is damaged.")
        out = {n: raw[i * 16:i * 16 + 16] for i, n in enumerate(
            ("ATIME", "MTIME", "CTIME", "CRTIME"))}
        for i, n in enumerate(("GEN", "MODE", "SIZE", "PARENT", "LINKS",
                               "XATTR", "RDEV", "FLAGS", "UID", "GID")):
            out[n] = raw[64 + i * 8:72 + i * 8]
        size = int.from_bytes(out["SIZE"], "little")
        if int.from_bytes(out["MODE"], "little") >> 12 == 10 and \
                264 + size <= len(raw):
            out["SYMLINK"] = raw[264:264 + size]
        elsewhere, size, version, count = struct.unpack_from("<QIHH", raw, 176)
        if version == 1:                # 0 is from before 2008
            out["DACL_COUNT"] = struct.pack("<Q", count)
            if elsewhere:
                out["DACL_AT"] = struct.pack("<QQ", elsewhere, size)
            else:
                out["DACL_ACES"] = raw[192:264][:size]
        return out

    # --- what has gone -----------------------------------------------------------------

    @property
    def gone(self):
        if not self._searched:
            with self._lock:
                if self._gone is None:
                    self._gone = Gone()
                    damaged = self.pool.damaged
                    self._find_gone(self._gone)
                    # None of it is part of the pool.
                    self.pool.damaged = damaged
                    self._searched = True
        return self._gone

    def search_free_space(self, progress=None):
        """Looks through all of the pool's free space for deleted files, not
        only what is searched unasked. What was listed keeps its number, as
        a bookmark can have it. Returns how many more there are."""
        was, g = self.gone, Gone()
        damaged = self.pool.damaged
        try:
            self._find_gone(g, 1 << 80, progress)
        finally:
            self.pool.damaged = damaged
        self._gone = self._in_order(was, g)
        return len(self._gone.files) - len(was.files)

    def _in_order(self, was, g):
        """The new list, with those of the old one first and in its order."""
        def key(row):
            ino = self._inode(row[0], row[1])
            return (row[0].number, row[1], row[2]) + (
                (ino.generation,) if ino is not None else ())

        def folders(of):
            return {at: k for k, rows in of.folders.items() for at in rows}
        there = {}
        for at, row in enumerate(g.files):
            for k in (key(row), key(row)[:2] + key(row)[3:]):
                there.setdefault(k, []).append(at)
        taken, order = set(), []
        for at, row in enumerate(was.files):
            k = key(row)
            # By its name too, unless that was only found now.
            rows = there.get(k) or (there.get(k[:2] + k[3:], ()) if at in
                                    was.nameless else ())
            new = next((n for n in rows if n not in taken), None)
            if new is not None:
                taken.add(new)
            order.append((was, at) if new is None else (g, new))
        order += [(g, n) for n in range(len(g.files)) if n not in taken]
        above = {id(was): folders(was), id(g): folders(g)}
        files, g_folders, nameless, astray = [], {}, set(), set()
        for at, (of, n) in enumerate(order):
            files.append(of.files[n])
            folder = above[id(of)].get(n)
            if folder is not None:
                g_folders.setdefault(folder, []).append(at)
            if n in of.nameless:
                nameless.add(at)
            if n in of.astray:
                astray.add(at)
        g.files, g.folders = files, g_folders
        g.nameless, g.astray = nameless, astray
        return g

    def _find_gone(self, g, limit=None, progress=None):
        for d in list(self.datasets.values()):
            self._open(d)
            self.snapshots(d)
        seen, found, waiting = set(), {}, {}
        for d in list(self.datasets.values()):
            for num, name, folder, generation, c in \
                    d.log.removed if d.log is not None else ():
                then = copy.copy(d)
                then.gone, then.children = IN_LOG, []
                then.log = zfslog.Frozen(num, c)
                ino = self._inode(then, num)
                if ino is None:
                    continue
                found[d.number, num, ino.generation] = True
                g.folders.setdefault((d.number, folder, generation),
                                     []).append(len(g.files))
                g.files.append((then, num, name))
        lost = set()
        for place, (txg, _, bp) in enumerate(self.pool.states):
            try:
                mos = self.pool.object_set(bp)
                top = self.pool.names(mos, 1)["root_dataset"]
                rows = list(self._tree_then(mos, top))
            except (ValueError, KeyError, TypeError, struct.error):
                continue
            for number, own, parent, raw, snapshot in rows:
                live = self.datasets.get(number)
                if live is not None and live.guid != struct.unpack_from(
                        "<Q", raw, 112)[0]:
                    continue            # another one has its number now
                if live is None:
                    # A dataset that has been destroyed. The newest state
                    # that has it is the one to show it from.
                    if number not in lost and number < GONE:
                        lost.add(number)
                        self._lost(g, place, number, own, parent, raw,
                                   snapshot, mos)
                elif not snapshot and live.kind == ZPL and not live.why and \
                        live.snapshot_of is None:
                    self._gone_from(g, live, place, raw, seen, found,
                                    waiting)
        # What is older than those states is looked for in free space.
        Finder(self, g, {k: v for k, v in waiting.items() if v}).run(
            limit, progress)

    def _tree_then(self, mos, number):
        """(dataset, own name, dataset it is in, its record, whether it is a
        snapshot) of all there were in an earlier state."""
        p, seen = self.pool, set()
        queue = [(number, p.name, None)]
        while queue and len(seen) < MAX_DATASETS:
            number, own, parent = queue.pop()
            if number in seen:
                continue
            seen.add(number)
            try:
                _, head, _, _, kids = struct.unpack_from(
                    "<5Q", self._bonus(number, 96, mos).bonus)
                raw = self._bonus(head, 256, mos).bonus
            except ValueError:
                continue
            yield head, own, parent, raw, False
            for table, snapshot in ((struct.unpack_from("<Q", raw, 32)[0],
                                     True), (kids, False)):
                try:
                    names = p.names(mos, table) if table else {}
                except ValueError:
                    continue
                for name, n in sorted(names.items()):
                    if name.startswith("$") or not isinstance(n, int):
                        continue
                    if not snapshot:
                        queue.append((n, name, head))
                        continue
                    if n in self.datasets:
                        continue        # still there, as most will be
                    try:
                        yield n, name, head, self._bonus(n, 256,
                                                         mos).bonus, True
                    except ValueError:
                        pass

    def _lost(self, g, place, number, own, parent, raw, snapshot, mos):
        above = self._dataset_known(g, parent)
        if above is None:
            return
        d = Dataset(number, above.name + ("@" if snapshot else "/") + own,
                    raw)
        d.own_name, d.gone = own, place
        d.snapshot_of = above if snapshot else None
        d.snapshots, d.mos = [], mos
        (g.snapshots if snapshot else g.datasets).setdefault(
            parent, []).append(d)

    def _dataset_known(self, g, number):
        return self.datasets.get(number) or next(
            (d for ds in g.datasets.values() for d in ds
             if d.number == number), None)

    def _gone_from(self, g, live, place, raw, seen, found, waiting):
        """Adds the files a dataset had in an earlier state and has not
        now. `waiting` are those whose name was not found yet."""
        bp = Pointer(raw[128:256])
        if bp.hole or bp.raw == live.pointer.raw or bp.raw in seen:
            return
        seen.add(bp.raw)
        try:
            then = copy.copy(live)
            then.objects = self.pool.object_set(bp, live.objects.key)
            then.gone, then.log = place, None
            then.children = []
        except ValueError:
            return
        mine = [k for k in waiting if k[0] == live.number]
        for number, block in self.pool.changed(
                then.objects.meta, live.objects.meta, seen):
            g.read += 1
            if g.read > GONE_BLOCKS or len(found) > GONE_FILES:
                g.whole = False
                break
            slot, slots = 0, len(block) // 512
            while slot < slots:
                at = slot * 512
                kind, more = block[at], block[at + 12]
                num = number * slots + slot
                slot += 1 + (more if kind else 0)
                if kind not in (19, 20) or num >= SNAPSHOT_DIR:
                    continue
                ino = self._inode(then, num)
                if ino is None:
                    continue
                # Not by when it was created: FreeBSD changes that when a
                # file is given an earlier time.
                key = live.number, num, ino.generation
                if key in found or key in waiting:
                    continue
                now = self._inode(live, num)
                if now is not None and now.generation == key[2]:
                    continue
                waiting[key] = then
                mine.append(key)
        tables = {}
        for key in mine:
            ino = self._inode(then, key[1])
            if ino is None or ino.generation != key[2]:
                continue
            if ino.flags & 1:
                del waiting[key]        # an attribute, or a folder of them
                continue
            if ino.parent not in tables:
                tables[ino.parent] = self._names_then(then, ino.parent)
            folder, names = tables[ino.parent]
            if not names.get(key[1]):
                continue
            del waiting[key]
            found[key] = True
            for name in names[key[1]]:
                g.folders.setdefault(folder, []).append(len(g.files))
                g.files.append((then, key[1], name))

    def _names_then(self, d, num):
        """(what tells a folder from others, {object: [names in it]})"""
        ino, out = self._inode(d, num), {}
        if ino is None or not ino.is_dir:
            return None, out
        try:
            for name, value in self.pool.table(d.objects, num):
                if isinstance(value, int):
                    out.setdefault(value & (1 << 48) - 1, []).append(name)
        except (ValueError, struct.error):
            pass
        return (d.number, num, ino.generation), out

    def _gone_in(self, ino, path):
        """Entries for what is no longer in a folder."""
        out = []
        for at in self.gone.folders.get(
                (ino.dataset.number, ino.num, ino.generation), ()):
            d, num, name = self.gone.files[at]
            x = self._inode(d, num)
            if x is None:
                continue
            e = self._blank(name.decode("utf-8", "replace"), path,
                            self._node(GONE, at), num, x.kind)
            self._fill(e, x)
            e["deleted"] = True
            if d.number != self.top.number:
                e["dataset"] = d.name
            out.append(e)
        return out

    def _recovery(self, d, num, dn, size, at=None):
        """What to say of something that is no longer there, and how many
        sectors of it are something else's now."""
        if d.gone == IN_LOG:
            return ("Deleted just before the pool stopped. Only the pool's "
                    "log says so, and the pool still has all of it that was "
                    "written. When it was deleted is not in the log.", 0)
        if d.gone < 0:
            text = ("Found in free space, in an old copy of the pool's "
                    "records. When it was deleted is not known.")
            if at in self.gone.nameless:
                text += " Its name was not found."
            if at in self.gone.astray:
                text += (" The folder it was in was not found, so it is shown "
                         "in the top one.")
        else:
            txg, when, _ = self.pool.states[d.gone]
            text = ("Found in an earlier state of the pool, of %s "
                    "(transaction %d)." % (_when(when), txg))
            text += " It was deleted after that and before %s." % self._until(
                d, num)
        if dn is None:
            return text, 0
        damaged, bad, total, left = self.pool.damaged, 0, 0, CHECK_BYTES
        lost = 0
        try:
            for _, bp in self.pool.blocks(dn, -(-size // dn.block)):
                total += 1
                left -= bp.psize
                if left < 0:
                    break
                try:
                    self.pool.data(bp)
                except ValueError:
                    bad += 1
                    lost += -(-bp.psize // self.pool.sector)
        except ValueError:
            self.pool.damaged = damaged
            return text + (" The list of its blocks has been written over "
                           "since, so not all of its content can be read."
                           ), lost
        self.pool.damaged = damaged
        known = not self.pool.unchecked & {
            CHECKSUM.get(bp.checksum) for bp in dn.pointers}
        if bad:
            text += (" %d of its %d blocks have been written over since, and "
                     "cannot be read." % (bad, total))
        elif left < 0:
            text += (" The first %d MB of its content are still as they "
                     "were. The rest was not looked at."
                     % (CHECK_BYTES >> 20))
        elif total and known:
            text += (" All of its content still matches the pool's "
                     "checksums, so it is exactly as it was.")
        elif total:
            text += (" Its content can be read, and has a kind of checksum "
                     "Strata cannot check, so verify it before relying on "
                     "it.")
        return text, lost

    def _until(self, d, num):
        """The time of the first later state that can be seen not to have
        it."""
        p = self.pool
        want = self._inode(d, num) if num is not None else None
        for place in range(d.gone - 1, -1, -1):
            _, when, bp = p.states[place]
            try:
                dn = p.object(p.object_set(bp), d.number)
                if dn is None or len(dn.bonus) < 256 or struct.unpack_from(
                        "<Q", dn.bonus, 112)[0] != d.guid:
                    return _when(when)
                if want is None:
                    continue
                then = copy.copy(d)
                then.objects = p.object_set(Pointer(dn.bonus[128:256]),
                                            d.objects.key)
                if p.object(then.objects, num) is None:
                    return _when(when)
                ino = self._inode(then, num)
            except ValueError:
                continue
            if ino is not None and (not ino.links or
                                    ino.generation != want.generation):
                return _when(when)
        return _when(p.when)

    # --- content --------------------------------------------------------------------

    def _for(self, entry, stream):
        """(object, length) of what an entry has as content."""
        if stream:
            raise UnsupportedStream("ZFS", stream)
        node = entry["inode"]
        if node is None or node < 0:
            no_record(entry)
            return None, 0
        d, _ = self._split(node)
        if d is not None and self._open(d) and d.kind == ZVOL:
            return self._volume(d), d.size
        ino = self.inode(node)
        if ino is None:
            no_record(entry)
        if ino is None or ino.is_dir:
            return None, 0
        return (ino.link if ino.kind == "symlink" else ino.dnode), ino.size

    def _read(self, what, size, off, length):
        end = min(off + length, size)
        if what is None or off < 0 or off >= end:
            return b""
        if isinstance(what, bytes):
            return what[off:end]
        if isinstance(what, Body):
            return what.read(off, end - off, self.pool)
        return self.pool.content(what, off, end - off)

    def read_file(self, entry, max_bytes=None, stream=""):
        what, size = self._for(entry, stream)
        return self._read(what, size, 0, size if max_bytes is None
                          else max_bytes)

    def read_range(self, entry, off, length, stream=""):
        what, size = self._for(entry, stream)
        return self._read(what, size, off, length)

    def _volume(self, d):
        c = d.log.files.get(1) if d.log is not None else None
        return c.body if c is not None else self.pool.object(d.objects, 1)

    def runs(self, ino):
        """Where the content is, holes included, end to end. A compressed
        file's are the places of its packed blocks."""
        return self._layout(ino.dnode, ino.size)[0]

    def _layout(self, dn, size):
        """(runs, ways it is packed, blocks elsewhere, bytes in pointers,
        blocks)"""
        out, how, gaps, kept, count, at = [], set(), 0, 0, 0, 0
        sector = self.pool.sector
        if dn is None or isinstance(dn, Body):
            return out, [], 0, 0, 0
        size_ = -(-size // sector) * sector

        def add(offset, length, logical, sparse=False, kind=None, whole=0):
            last = out[-1] if out else None
            if kind is None and last and "unpacked" not in last and \
                    last["sparse"] == sparse and last["_end"] == logical and (
                    sparse or last["offset"] + last["length"] == offset):
                last["length"] += length
                last["_end"] += length
                return
            r = {"offset": offset, "length": length,
                 "logical": logical // sector, "sparse": sparse,
                 "initialised": True, "_at": logical, "_end": logical + (
                     length if kind is None else whole)}
            if kind is not None:
                r["compression"], r["unpacked"] = kind, whole
            out.append(r)

        for n, bp in self.pool.blocks(dn, -(-size // dn.block)):
            start = n * dn.block
            if start > at:
                add(0, start - at, at, True)
            at = start + dn.block
            count += 1
            kind = None if bp.compress == OFF else \
                COMPRESSION.get(bp.compress, "unknown")
            if kind:
                how.add(kind)
            if bp.embedded:
                kept += 1
                continue
            copies = self.pool.pieces(bp)
            if not copies:
                gaps += 1
                continue
            for i, (place, length) in enumerate(copies[0]):
                add(place, length, start + (0 if kind or not i else sum(
                    x for _, x in copies[0][:i])), False, kind,
                    0 if i else bp.lsize)
        if size_ > at:
            add(0, size_ - at, at, True)
        for r in out:
            left = max(0, size - r.pop("_at"))
            r.pop("_end")
            r["block"] = r["offset"] // sector
            r["blocks"] = -(-r["length"] // sector)
            r["used"] = r["length"] if "unpacked" in r else \
                min(r["length"], left)
        return out, sorted(how), gaps, kept, count

    # --- folders --------------------------------------------------------------------

    def locked_at(self, node):
        """Why a folder shows nothing, if it is a dataset still locked."""
        if node < 0 or node >> OBJECT_BITS == GONE:
            return None
        d, _ = self._split(node)
        return d.why if d is not None and not self._open(d) and d.locked \
            else None

    def listdir(self, node=None, path="/"):
        node = self.root_node if node is None else node
        if node < 0:
            return []
        d, num = self._split(node)
        if d is None:
            return []
        if num == ZFS_DIR:
            return [self._made("snapshot", d, SNAPSHOT_DIR, path)]
        if node >> OBJECT_BITS == GONE:
            ino = self._inode(d, num)
            out = self._gone_in(ino, path) if ino is not None and \
                ino.is_dir else []
            return sorted(out, key=lambda e: (not e["is_dir"],
                                              e["name"].lower()))
        if num == SNAPSHOT_DIR:
            out = [self._mounted(s, path) for s in self.snapshots(d)
                   + self.gone.snapshots.get(d.number, [])]
            return sorted(out, key=lambda e: e["name"].lower())
        readable = self._open(d) and d.kind == ZPL
        out, at_top = [], num == (d.root if readable else 0)
        if at_top and d.snapshot_of is None:
            if self.snapshots(d) or self.gone.snapshots.get(d.number):
                out.append(self._made(".zfs", d, ZFS_DIR, path))
            out += [self._mounted(c, path) for c in d.children
                    + self.gone.datasets.get(d.number, [])]
        ino = self._inode(d, num) if readable else None
        if ino is not None and ino.is_dir:
            taken = {e["name"] for e in out}
            try:
                for name, value in self._table(d, num):
                    if not isinstance(value, int):
                        continue
                    e = self._entry(d, name, value, path)
                    if e["name"] in taken and e["is_dir"] and \
                            not self._any(d, e["number"]):
                        continue        # where the other one is mounted
                    out.append(e)
            except (Unreadable, ValueError, struct.error):
                self.pool.damaged += 1
            if d.gone is None and d.snapshot_of is None:
                out += [e for e in self._gone_in(ino, path)
                        if not (e["is_dir"] and e["name"] in taken)]
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower(),
                                e["deleted"]))
        return out

    def _any(self, d, num):
        try:
            return any(True for _ in self._table(d, num))
        except ValueError:
            return False

    def _blank(self, name, path, node, number, kind):
        return {
            "name": name, "path": path.rstrip("/") + "/" + name,
            "inode": node, "number": number, "is_dir": kind == "dir",
            "deleted": False, "type": kind, "size": 0, "mode": None,
            "uid": None, "gid": None, "links": None, "created": None,
            "modified": None, "accessed": None, "changed": None,
            "deleted_at": None, "system": False, "id": "zfs:%d" % node}

    def _made(self, name, d, num, path):
        """A folder that is not in the volume: Linux makes it up too."""
        e = self._blank(name, path, self._node(d.number, num), num, "dir")
        e["dataset"] = d.name
        return e

    def _mounted(self, d, path):
        """A dataset, as an entry of the folder it is shown in."""
        if d.gone is not None:
            damaged = self.pool.damaged
            self._open(d)
            self.pool.damaged = damaged
        ok, node = self._open(d), self._node(d.number, 0)
        if ok and d.kind == ZVOL:
            e = self._blank(d.own_name, path, node, 1, "file")
            e.update(size=d.size, created=d.created)
        else:
            e = self._blank(d.own_name, path, node, d.root or 0, "dir")
            ino = self.inode(node) if ok else None
            if ino is not None:
                self._fill(e, ino)
        e["dataset"], e["deleted"] = d.name, d.gone is not None
        if d.locked:
            e["locked"] = True
        return e

    def _entry(self, d, name, value, path):
        name = name.decode("utf-8", "replace")
        num = value & (1 << 48) - 1
        node = self._node(d.number, num)
        ino = self._inode(d, num) if node is not None else None
        kind = ino.kind if ino is not None else TYPES.get(value >> 60, "")
        # When only the name can be read the node is negative, and opens
        # nothing.
        e = self._blank(name, path, node if ino is not None else
                        -(num & (1 << NODE_BITS) - 1), num, kind)
        if ino is not None:
            self._fill(e, ino)
        if d is not self.top:
            e["dataset"] = d.name
        e["deleted"] = d.gone is not None
        return e

    @staticmethod
    def _fill(e, ino):
        e.update(size=0 if ino.is_dir else ino.size,
                 mode=statmod.filemode(ino.mode), uid=ino.uid, gid=ino.gid,
                 links=ino.links, created=ino.crtime, modified=ino.mtime,
                 accessed=ino.atime, changed=ino.ctime)

    # --- details ----------------------------------------------------------------------

    def xattrs(self, ino, cap=XATTR_VALUE_CAP):
        """[(name, value up to `cap` bytes, whole size)]"""
        out = {}
        if ino.xattr_dir:
            # Each is a file, in a folder that has no name.
            try:
                for name, value in self._table(ino.dataset, ino.xattr_dir):
                    x = self._inode(ino.dataset, value & (1 << 48) - 1) \
                        if isinstance(value, int) else None
                    if x is not None:
                        out[name.decode("utf-8", "replace")] = (
                            self._read(x.dnode, x.size, 0, cap), x.size)
            except ValueError:
                self.pool.damaged += 1
        if len(ino.inline_xattrs) > 12:
            try:
                for name, v in nvlist(ino.inline_xattrs)[0].items():
                    if isinstance(v, bytes):
                        out[name] = v[:cap], len(v)
            except ValueError:
                self.pool.damaged += 1
        for name, v in ino.change.xattrs.items() if ino.change else ():
            out.pop(name, None)
            if v is not None:
                out[name] = v[:cap], len(v)
        return [(n, v, size) for n, (v, size) in sorted(out.items())]

    def stat(self, entry):
        node, sector = entry["inode"], self.pool.sector
        info = {"filesystem": self.name, "cluster_size": sector,
                "inode": entry.get("number")}
        if node is None or node < 0:
            info["recovery"] = (
                "The folder has this name, and the file's own record cannot "
                "be read.")
            return info
        d, num = self._split(node)
        if d is None:
            return info
        info["dataset"] = d.name
        if num in (ZFS_DIR, SNAPSHOT_DIR):
            info["note"] = ("This folder is not in the volume. Linux makes it "
                            "up in the same way, to show the snapshots in.")
            return info
        if not self._open(d):
            info["note"] = d.why
            if d.gone is not None:
                info["recovery"] = self._recovery(d, None, None, 0)[0]
            return info
        notes = []
        if d.kind == ZVOL:
            dn, size = self._volume(d), d.size
            notes.append("A ZFS volume: a disk kept inside the pool, shown "
                         "here as a file.")
            if isinstance(dn, Body):
                notes.append(zfslog.note(d.log.files[1]))
        else:
            ino = self._inode(d, num)
            if ino is None:
                info["recovery"] = "The file's own record cannot be read."
                return info
            info.update(uid=ino.uid, gid=ino.gid, links=ino.links,
                        mode=statmod.filemode(ino.mode), inode=ino.num,
                        flags="0x%X" % ino.flags, generation=ino.generation)
            attrs = self.xattrs(ino)
            if attrs:
                info["xattrs"] = [
                    {"name": n, "size": size, "truncated": size > len(v),
                     "value": base64.b64encode(v).decode("ascii")}
                    for n, v, size in attrs]
            if not ino.flags & zfsacl.TRIVIAL and ino.acl:
                try:
                    info["access"] = zfsacl.entries(ino.acl, ino.acl_count)
                except ValueError as exc:
                    notes.append(str(exc))
            dn, size = (ino.dnode, ino.size) if ino.kind == "file" \
                else (None, 0)
            if ino.change is not None and (ino.change.new or
                                           ino.change.said):
                notes.append(zfslog.note(ino.change))
        g = self._gone
        if d is self.top and num == d.root and g is not None:
            if g.full:
                notes.append(
                    "Free space has more old records of files than Strata "
                    "keeps, so some deleted files are not listed.")
            if not g.whole:
                notes.append(
                    "Not all of the pool was searched for older deleted "
                    "files%s." % (": %.1f of %.1f GB of free space" % (
                        g.searched / 1e9, g.free / 1e9) if g.free else ""))
            if g.newer:
                notes.append(
                    "Free space has records of %d files that are newer than "
                    "the pool's last whole state. They were being written "
                    "when it stopped, and are not listed." % g.newer)
            if notes:
                info["note"] = " ".join(notes)
        info["mapping"] = "none"
        if d.gone is not None:
            info["recovery"], lost = self._recovery(
                d, num if node >> OBJECT_BITS == GONE else None, dn, size,
                node & (1 << OBJECT_BITS) - 1)
            if lost:
                info["blocks_reused"] = lost
        if dn is not None:
            try:
                runs, how, gaps, kept, count = self._layout(dn, size)
            except (Unreadable, ValueError) as exc:
                info["note"] = " ".join(notes + [str(exc)])
                return info
            if dn.block:
                info["record_size"] = dn.block
            if count:
                info["mapping"] = "inline" if kept == count else "extents"
            if kept:
                notes.append(
                    "Its content is small enough to be kept in the pointer "
                    "to it, and has no place of its own." if kept == count
                    else "%d of its %d blocks are small enough to be kept in "
                    "the pointers to them, and have no place of their own."
                    % (kept, count))
            if how:
                notes.append("Compressed with %s." % " and ".join(how))
            if any(not r["sparse"] for r in runs) or not kept and runs:
                info["runs"] = runs
                if any("unpacked" in r for r in runs):
                    info["runs_compressed"] = True
            if gaps:
                notes.append("%d of its blocks are not on this device.%s" % (
                    gaps, self.pool._elsewhere()))
        if notes:
            info["note"] = " ".join(notes)
        return info

    # --- the volume -------------------------------------------------------------------

    def waiting(self):
        """Names of the datasets with changes in their log that are not
        shown: those still locked, and any with a log that cannot be read to
        its end."""
        if self._waiting is None:
            self._waiting = []
            for d in list(self.datasets.values()):
                if d.snapshot_of is None and not self._open(d) and \
                        d.objects is not None and next(zfslog.records(
                            self.pool, d.objects), None) or \
                        d.log is not None and d.log.problem:
                    self._waiting.append(d.name)
        return self._waiting

    def away(self):
        """Names of the datasets whose log goes on, or starts, on a device
        that is not here."""
        self.waiting()
        return [d.name for d in list(self.datasets.values())
                if d.objects is not None and d.snapshot_of is None and
                d.gone is None and d.objects.log_away]

    def replayed(self):
        """{dataset: how many records of its log were done again}"""
        return {d.name: d.log.count for d in list(self.datasets.values())
                if self._open(d) and d.log is not None and d.log.count}

    def skipped(self):
        """{dataset: how many records of its log could not be applied}"""
        return {d.name: d.log.astray for d in list(self.datasets.values())
                if self._open(d) and d.log is not None and d.log.astray}

    def clean(self):
        """False when the pool was in use when its last change was written.
        The pool itself is always whole."""
        return self.pool.state == 1

    def damage_texts(self):
        return [BAD_BLOCKS % self.pool.damaged] if self.pool.damaged else []

    def info(self):
        p = self.pool
        rows = []
        for d in sorted((d for d in list(self.datasets.values())
                         if d.snapshot_of is None), key=lambda d: d.name):
            self._open(d)
            rows.append({
                "name": d.name, "kind": "volume" if d.kind == ZVOL else
                "file system", "created": d.created,
                "referenced": d.referenced, "mountpoint": d.mountpoint,
                "encrypted": d.encrypted, "locked": d.locked,
                "encryption": d.record.name if d.record else None,
                "problem": d.why,
                "snapshots": [{"name": s.own_name, "created": s.created,
                               "referenced": s.referenced}
                              for s in self.snapshots(d)]})
        used, unknown = p.features
        return {
            "type": self.name, "label": p.name, "uuid": "%d" % p.guid,
            "block_size": p.sector, "cluster_size": p.sector,
            "size": p.size(),
            "version": p.version, "generation": p.txg,
            "last_written": _when(p.when),
            "earlier_states": len(p.states),
            "earliest_state": _when(p.states[-1][1]) if p.states else None,
            "layout": "; ".join(p.disks.describe()) if p.disks else p.layout,
            "device_groups": p.vdevs,
            "device_path": None if p.disks else p.device.get("path"),
            "hostname": p.config.get("hostname"),
            "hostid": "%08x" % p.config["hostid"]
            if isinstance(p.config.get("hostid"), int) else None,
            "datasets": rows, "features": used, "features_unknown": unknown,
            "checksums_not_checked": sorted(p.unchecked),
            "damaged_blocks": p.damaged, "clean": self.clean(),
            "damage": self.damage_texts(),
            "log_waiting": self.waiting(), "log_replayed": self.replayed(),
            "log_skipped": self.skipped(), "log_elsewhere": self.away(),
            "free_search": self.free_search(),
        }

    def free_search(self):
        """How much of the free space was searched for deleted files, when
        there is more that can be."""
        g = self._gone
        return {"searched": g.searched, "free": g.free} if \
            g is not None and g.searched < g.free and not g.full else None

    def allocated_extents(self):
        """All space in use, from the pool's own record of it."""
        spans = self.pool.allocated()
        return [(0, START)] + spans if spans else []


class ZfsVault(object):
    """A pool with encrypted datasets, presented the way a BitLocker or LUKS
    volume is, so the same unlock flow serves it. As with APFS nothing is
    under the file system: each dataset is decrypted inside it. Datasets can
    have different keys, so there may be more to unlock after the first."""

    valid = True

    def __init__(self, source, size=None):
        self.source, self.keyring = source, zfskeys.Keyring()
        self.size = self.plaintext_size = \
            size if size is not None else getattr(source, "size", 0)
        self.filesystem = ZfsFS(source, self.keyring)
        self._note()

    def _note(self):
        self.roots = self.filesystem.encryption()
        self.filesystem.locked = any(d.locked for _, _, ds in self.roots
                                     for d in ds)

    @property
    def encrypted(self):
        return bool(self.roots)

    @property
    def unlocked(self):
        """Whether something was unlocked. There may be more."""
        return any(not d.locked for _, _, ds in self.roots for d in ds)

    def unlock(self, password, progress=None, bek_key=None):
        """With a passphrase or a key's digits, or `bek_key`, the content of
        a key file."""
        secret = bek_key if bek_key is not None else password
        if not secret:
            return {"unlocked": False, "reason": _t("luks.password_supplied")}
        before = {d.name for _, _, ds in self.roots for d in ds
                  if not d.locked}
        new = self.keyring.add(secret)
        self.filesystem = ZfsFS(self.source, self.keyring)
        self._note()
        if progress:
            progress(1.0)
        opened = [d for _, _, ds in self.roots for d in ds
                  if not d.locked and d.name not in before]
        if not opened:
            self.keyring.drop(new)
            return {"unlocked": False, "reason": _t("zfs.wrong_key") % len(
                [r for r in self.roots if r[0].locked])}
        left = [top.name for top, _, _ in self.roots if top.locked]
        return {"unlocked": True, "verified": True, "reason": None,
                "encryption": ", ".join(sorted({d.record.name
                                                for d in opened})),
                "protector": _t("zfs.key_of") % ", ".join(sorted(
                    {top.name for top, _, ds in self.roots
                     if any(d in opened for d in ds)})),
                "still_locked": left}

    def read(self, offset, length):
        raise ValueError(_t("zfs.no_plaintext_device"))

    def info(self):
        rows, forms = [], set()
        for top, record, ds in self.roots:
            if top.locked:
                forms.add(record.form)
            rows.append({
                "type": top.name, "usable": top.locked,
                "note": _t("zfs.root_locked" if top.locked else
                           "zfs.root_open") % (record.name, KEY_FORMS.get(
                               record.form, "its key"), len(ds))})
        return {
            "type": "zfs", "valid": True,
            "volume": self.filesystem.pool.name,
            "description": self.filesystem.pool.name,
            "encryption": ", ".join(sorted({r.name
                                            for _, r, _ in self.roots})),
            "protectors": rows, "recoverable": bool(forms),
            # The rest of the pool can be read without.
            "optional": True, "locked": self.filesystem.locked,
            "accepts": ["keyfile", "password"] if forms else [],
            "findings": [_t("zfs.unlock_note")],
        }


def open_vault(source, size=None):
    """A ZfsVault when the pool has encrypted datasets, else None."""
    try:
        v = ZfsVault(source, size)
    except (ValueError, struct.error, IndexError):
        return None
    return v if v.encrypted else None
