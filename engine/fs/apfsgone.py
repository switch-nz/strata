"""Deleted files on APFS volumes.

APFS never writes over a block of its catalog: a changed one goes to a new
place, and the old one is only marked as free. Until something else is written
there it holds what the catalog said before: files' names, their folders, their
times and sizes, and where their content was. An object number is never used
twice, so a number that the catalog does not have any more is a file or folder
that was deleted.

The parts of the container that no file uses are gone through for such blocks.
The volumes of a container share its space, and a block does not say which it
belongs to. It counts for a volume when the volume's map has the block's own
number, or when it holds something that is still on the volume as well, or when
such a block leads to it: another state of the same block, the same file or
name in both, or a file in one and its name in the other.

The catalog of an encrypted volume is encrypted too, and a block's place is
part of how. Once such a volume is unlocked, the start of each block is
decrypted with its key, and those that come out as a catalog block are its
own."""

import calendar
import struct
import threading
import time
from collections import ChainMap, defaultdict

from . import apfskeys, fatlost

NAME = fatlost.NAME
NODE = fatlost.NODE
LEAF = b"\x00\x00\x00\x0e\x00\x00\x00"          # after the lowest type byte
KINDS = (2, 3)
NOTHING = bytes(32)
READ = 4 << 20
MOST = 20000            # old blocks that are held to tell whose they are

NOTE = ("This folder is not on the volume. It lists deleted files and folders "
        "that were in a folder whose own record was not found.")
OTHERS = (" %d more old blocks of a catalog were found, and which of the "
          "container's volumes they are from is not known.")
FOUND = ("This was deleted. Its record was found in an older copy of a catalog "
         "block, and says what the %s was like at transaction %d; the volume is "
         "now at transaction %d. APFS does not record when it was deleted.")
LOST = ("The catalog that is in use does not have this %s, but an older copy of "
        "one of its blocks does, as it was at transaction %d. The catalog is "
        "damaged, so it may not have been deleted.")
USED = (" %d of its %d blocks are in use now. Either files that are there now "
        "share this content, as copies on APFS do, or something else has been "
        "written there since.")
FREE = (" None of its %d blocks is known to be in use now. They may have been "
        "used and freed again in between, so verify the content before relying "
        "on it.")
CUT = ("Only the first %d of this deleted file's %d bytes can be placed: no "
       "record of its further pieces was found. They can be read on their own.")
NO_EXTENTS = " Nothing was found that says where its content was."
NO_INODE = (" Only its name was found, not the record that describes it, so its "
            "size, times and content are not known.")


def _free_spans(vol):
    """(offset, end) of what no file of the container uses."""
    end = min(vol.source.size, vol.c.nx["block_count"] * vol.block_size)
    at = 0
    for lo, hi in sorted(vol.allocated_extents()):
        if lo > at:
            yield at, min(lo, end)
        at = max(at, hi)
        if at >= end:
            return
    yield at, end


def _plain(vol, block, raw):
    """A block of the volume's catalog as it was before it was encrypted, or
    the start of one."""
    if not vol.encrypted:
        return raw
    return apfskeys.decrypt_sectors(vol.keys[0], vol.keys[1], block
                                    * (vol.block_size // apfskeys.SECTOR), raw)


def _old_blocks(vol, progress):
    """(block, its bytes) of catalog blocks that no volume uses now. Where
    they are is kept with the image: they are the same for every volume of
    the container."""
    source, size = vol.source, vol.block_size
    keep = None
    if not vol.encrypted and getattr(source, "over", None) is None and hasattr(source, "offset"):
        keep = getattr(source, "source", None)
    known = getattr(keep, "_apfs_old", None) or {}
    if keep is not None and source.offset in known:
        for block in known[source.offset]:
            yield block, source.read_at(block * size, size)
        return
    found = []
    for block, raw in _look(vol, progress):
        found.append(block)
        yield block, raw
    if keep is not None:
        try:
            keep._apfs_old = dict(known)
            keep._apfs_old[source.offset] = found
        except AttributeError:
            pass


def _look(vol, progress):
    from .apfs import _object_ok
    size, volumes = vol.block_size, vol.c.volumes()
    now = {hit[0] for v in volumes for hit in v.omap.values()}
    spans = [(-(-lo // size) * size, hi // size * size)
             for lo, hi in _free_spans(vol)]
    total = max(1, sum(max(0, hi - lo) for lo, hi in spans))
    done = 0
    for lo, hi in spans:
        while lo < hi:
            raw = vol.source.read_at(lo, min(READ, hi - lo))
            if not raw:
                break
            for at in _starts(vol, lo, raw):
                if at + size <= len(raw) and (lo + at) // size not in now:
                    block = _plain(vol, (lo + at) // size, raw[at:at + size])
                    if block[32] & 2 and any(block[:8]) and _object_ok(block):
                        yield (lo + at) // size, block
            lo += len(raw)
            done += len(raw)
            if progress is not None:
                progress(min(1.0, done / float(total)))


def _starts(vol, lo, raw):
    """Where in `raw`, which is at `lo`, a block starts as a leaf of a catalog
    does."""
    size = vol.block_size
    if vol.encrypted:
        for at in range(0, len(raw) - 31, size):
            head = raw[at:at + 32]
            if head != NOTHING:
                head = _plain(vol, (lo + at) // size, head)
                # Its type says that it is encrypted.
                if head[24] in KINDS and head[27] in (0, 0x10) and \
                        head[25:27] + b"\0" + head[28:] == LEAF:
                    yield at
        return
    n = raw.find(LEAF, 25)
    while n >= 0:
        if (n - 25) % size == 0 and raw[n - 1] in KINDS:
            yield n - 25
        n = raw.find(LEAF, n + 1)


def _empty():
    return {"inode": {}, "drec": {}, "extent": {}, "dstream": {}, "xattr": {}}


def _is_ours(live, recs):
    """Whether something in a block is on this volume still."""
    for oid, ino in recs["inode"].items():
        now = live["inode"].get(oid)
        if oid > 3 and now and now.get("created") \
                and now["created"] == ino.get("created") \
                and now.get("parent") == ino.get("parent"):
            return True
    for parent, names in recs["drec"].items():
        now = {(d["name"], d["file_id"], d["added"])
               for d in live["drec"].get(parent, ())}
        # Folder 1 holds the top folder of each volume, all alike.
        if parent != 1 and any((d["name"], d["file_id"], d["added"]) in now
                               for d in names):
            return True
    return False


def _second(when):
    try:
        return calendar.timegm(time.strptime(when[:19], "%Y-%m-%dT%H:%M:%S"))
    except (TypeError, ValueError):
        return None


def _traces(number, recs):
    """What ties a block to others of its volume: its own number, which no
    two volumes share, and the files and names it holds with their times. A
    file's record and its name agree on the number, the folder and the name,
    and are from the same moment where it was made there."""
    out = {("block", number)}
    links = [(oid, ino.get("parent"), ino.get("xname"), ino.get("created"))
             for oid, ino in recs["inode"].items()]
    for oid, parent, _name, made in links:
        if oid > 3 and made:
            out.add(("file", oid, parent, made))
    for parent, names in recs["drec"].items():
        for d in names:
            if parent != 1 and d["added"]:
                out.add(("name", parent, d["name"], d["file_id"], d["added"]))
                links.append((d["file_id"], parent, d["name"], d["added"]))
    for oid, parent, name, made in links:
        when = _second(made)
        if oid > 3 and name and when is not None:
            # Two moments within a second share one of these.
            out.update(("link", oid, parent, name, when + n) for n in (0, 1))
    return out


def _led_to(ours, others):
    """Those of `others`, {block: traces}, that the traces `ours` lead to,
    from one to the next."""
    held = defaultdict(list)
    for block, traces in others.items():
        for t in traces:
            held[t].append(block)
    out, queue = set(), list(ours)
    while queue:
        for block in held.pop(queue.pop(), ()):
            if block not in out:
                out.add(block)
                queue += others[block]
    return out


class Lost(object):
    """What ApfsVolume has of this. It is looked for once the volume is walked
    or the folder is opened, as fatlost.Lost does."""
    _lost = None                # {folder: [names]} of what was deleted
    lost_store = None           # (read, write) of what an earlier look found
    lost_pending = False
    lost_label = "Looking for deleted files"
    lost_detail = "One pass over what no file of the container uses."
    _more = None                # what the old blocks say, beside the catalog
    _unplaced = 0

    def _init_lost(self):
        self._lost_lock = threading.Lock()
        self._keys_lost()

    def _keys_lost(self):
        """Nothing can be told of a volume that is locked, and nothing is
        deleted from one that is sealed. Called again when its keys are
        set."""
        self._lost = {} if self.sealed or self.encrypted \
            and self.keys is None else None
        self._more = None
        self.__dict__.pop("_live_spans", None)

    def find_lost(self, progress=None):
        with self._lost_lock:
            if self._lost is None:
                kept = self.lost_store[0]() if self.lost_store else None
                fresh = kept is None
                if fresh:
                    blocks = _old_blocks(self, progress)
                else:
                    self._unplaced = sum(1 for _b, use in kept if not use)
                    blocks = ((b, _plain(self, b, self.source.read_at(
                        b * self.block_size, self.block_size)))
                        for b, use in kept if use)
                self._read_old(blocks, kept if fresh else ())
            return self._lost

    def _read_old(self, blocks, kept):
        from .apfs import BTreeNode
        live = self._catalog()
        others = [v for v in self.c.volumes() if v.oid != self.oid]
        gone, ages = _empty(), {}
        used, unplaced = [], []
        ours, unsure = set(), {}
        for block, raw in blocks:
            recs = _empty()
            try:
                node = BTreeNode(raw, self.block_size)
                self._read_leaf(node, recs)
            except (struct.error, ValueError, IndexError):
                continue
            number, xid = node.hdr.oid, node.hdr.xid
            if xid > self.c.nx["next_xid"]:
                continue
            if kept is None and others and not self.encrypted:
                if number not in self.omap and not _is_ours(live, recs):
                    if not any(number in v.omap for v in others):
                        unplaced.append(block)
                        if len(unsure) < MOST:
                            unsure[block] = _traces(number, recs)
                    continue
                if len(ours) < 1 << 20:
                    ours |= _traces(number, recs)
            if self._add(live, gone, ages, recs, xid):
                used.append(block)
        led = _led_to(ours, unsure) if unsure else ()
        for block in sorted(led):
            raw, recs = self.source.read_at(
                block * self.block_size, self.block_size), _empty()
            node = BTreeNode(raw, self.block_size)
            self._read_leaf(node, recs)
            if self._add(live, gone, ages, recs, node.hdr.xid):
                used.append(block)
        if led:
            unplaced = [b for b in unplaced if b not in led]
        if kept is None:
            self._unplaced = len(unplaced)
            if self.lost_store:
                self.lost_store[1](sorted([(b, 1) for b in used]
                                          + [(b, 0) for b in unplaced]))
        lost = self._place(live, gone)
        self._more = {k: ChainMap(live[k], gone[k]) for k in gone}
        self._ages = ages
        self._lost = lost

    @staticmethod
    def _add(live, gone, ages, recs, xid):
        """Keep what is newest of what the catalog does not have."""
        some = False

        def newer(what):
            if ages.get(what, -1) >= xid:
                return False
            ages[what] = xid
            return True

        for oid, ino in recs["inode"].items():
            if oid not in live["inode"] and newer(("inode", oid)):
                gone["inode"][oid] = ino
                some = True
        for parent, names in recs["drec"].items():
            for d in names:
                n = d["file_id"]
                if n and d["name"] and n not in live["inode"] \
                        and newer(("name", n)):
                    gone["drec"][n] = parent, d
                    some = True
        for oid, pieces in recs["extent"].items():
            if oid in live["extent"]:
                continue
            for e in pieces:
                if newer(("extent", oid, e["logical"])):
                    gone["extent"].setdefault(oid, {})[e["logical"]] = e
                    some = True
        for oid, attrs in recs["xattr"].items():
            if oid in live["inode"]:
                continue
            for x in attrs:
                if newer(("xattr", oid, x["name"])):
                    gone["xattr"].setdefault(oid, {})[x["name"]] = x
                    some = True
        return some

    @staticmethod
    def _place(live, gone):
        """{folder: [names]}, and in `gone` the records as the catalog's."""
        for kind in ("extent", "xattr"):
            gone[kind] = {oid: list(d.values())
                          for oid, d in gone[kind].items()}
        names, gone["drec"] = gone["drec"], {}
        for oid, ino in gone["inode"].items():
            if oid not in names and oid > 3 and ino.get("mode"):
                # The name an inode keeps is that of its first link.
                names[oid] = ino["parent"], {
                    "name": ino.get("xname") or "object %d" % oid,
                    "file_id": oid, "added": None,
                    "kind": 4 if ino["is_dir"] else 0}

        def is_dir(n):
            if n in live["inode"]:
                return bool(live["inode"][n].get("is_dir"))
            ino = gone["inode"].get(n)
            return n in names and (ino["is_dir"] if ino and "is_dir" in ino
                                   else names[n][1]["kind"] == 4)

        out = {}
        for oid, (parent, d) in names.items():
            above, seen = parent, {oid}
            while above not in live["inode"] and above in names \
                    and above not in seen and is_dir(above):
                seen.add(above)
                above = names[above][0]
            placed = above in live["inode"] and is_dir(above) \
                or parent in names and is_dir(parent) and above not in seen
            out.setdefault(parent if placed else NODE, []).append(d)
        return out

    def _records_of(self):
        """The catalog, and after it what the old blocks say."""
        live = self._catalog()
        if self._more is None or self._more["inode"].maps[0] \
                is not live["inode"]:
            return live
        return self._more

    def _is_gone(self, oid):
        return bool(self._lost) and self._more is not None \
            and oid not in self._catalog()["inode"]

    def _gone_known(self, oid, end, size):
        """Refuse what of a deleted file is asked for past the last piece
        that was found: it is not the file's end."""
        if not self._is_gone(oid):
            return
        got = sum(r["length"] for r in self.runs(oid))
        if got < end:
            raise ValueError(CUT % (got, size) if got else NO_EXTENTS.strip())

    def _lost_top(self, path):
        """The folder made for those whose folder is not known."""
        some = self.lost_pending if self._lost is None else \
            NODE in self._lost or self._unplaced
        return [{"name": NAME, "path": path.rstrip("/") + "/" + NAME,
                 "oid": NODE, "is_dir": True, "deleted": False, "size": 0,
                 "created": None, "modified": None, "accessed": None,
                 "changed": None, "added": None, "uid": None, "gid": None,
                 "streams": [], "id": "apfs:lost", "made": True}] \
            if some else []

    def _lost_stat(self):
        return {"filesystem": "APFS", "note": NOTE + (
            OTHERS % self._unplaced if self._unplaced else "")}

    def _gone_text(self, entry):
        """What is known of a deleted file, for its details."""
        from .apfs import BAD_CATALOG, BAD_MAP
        oid, kind = entry["oid"], "folder" if entry["is_dir"] else "file"
        age = self._ages.get(("inode", oid), self._ages.get(("name", oid), 0))
        harmed = any(t.startswith((BAD_CATALOG, BAD_MAP))
                     for t in self.damage_texts())
        out = LOST % (kind, age) if harmed else FOUND % (
            kind, age, self.c.nx["xid"])
        if oid not in self._more["inode"]:
            return out + NO_INODE
        if entry["is_dir"]:
            return out
        spans = sorted((e["phys"], e["phys"] + -(-e["length"]
                                                 // self.block_size))
                       for e in self._more["extent"].get(self._stream_id(
                           oid, self._more), ()) if e["phys"])
        total = sum(b - a for a, b in spans)
        if not total:
            return out + (NO_EXTENTS if entry.get("size")
                          and "_decmpfs" not in entry else "")
        used = 0
        for lo, hi in self._live_blocks():
            for a, b in spans:
                used += max(0, min(b, hi) - max(a, lo))
        if total * self.block_size < (entry.get("size") or 0):
            out += " " + CUT % (total * self.block_size, entry["size"])
        return out + (USED % (min(used, total), total) if used
                      else FREE % total)

    def _live_blocks(self):
        """(first, end) blocks that files and catalogs use now, each block
        once."""
        got = self.__dict__.get("_live_spans")
        if got is None:
            got, size = [], self.block_size
            spans = [(lo // size, -(-hi // size))
                     for lo, hi in self.allocated_extents()]
            spans += [(hit[0], hit[0] + 1) for v in self.c.volumes()
                      for hit in v.omap.values()]
            for lo, hi in sorted(spans):
                if got and lo <= got[-1][1]:
                    got[-1][1] = max(got[-1][1], hi)
                else:
                    got.append([lo, hi])
            self._live_spans = got
        return got
