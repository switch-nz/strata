"""Folders on FAT and exFAT that no other folder names any more.

A folder is listed by the entry its parent has for it. When that entry has been
written over, or the volume was formatted again, the folder is still in its
clusters, with the names, sizes, times and places of the files in it. The free
clusters are gone through for those: a FAT folder starts with an entry for
itself that names its own cluster, and an exFAT entry carries a checksum. A
cluster in the middle of a folder has no such start on FAT, and counts when
every record in it is one that a FAT driver writes."""

import struct
import threading

NAME = "$OrphanFiles"
NODE = 0xFFFFFFFE               # no cluster number: the folder made for these
NOTE = ("This folder is not on the volume. It lists the folders found in free "
        "clusters that no other folder names any more, with what is in them. "
        "They were deleted, or are from before the volume was formatted.")

FOLDER_NOTE = ("No folder names this one. It was found in the volume's free "
               "clusters, so its name is not known, and where it was is not "
               "either. When a folder was not in one piece, its other parts are "
               "listed on their own. What it lists was deleted with it or before.")

PART_NOTE = ("This is a later part of a folder. It was found in the volume's "
             "free clusters, and which folder it is a part of is not recorded. "
             "What it lists was deleted with it or before.")

TAKEN_NOTE = ("The folder %s is in the place of this deleted folder now, so "
              "nothing of what this one listed is left there.")

CUT_NOTE = ("This is the first name in a part of a folder, and the end of its "
            "long name can be in another part. It may not be the whole name.")

DOT = b".          "
DOTDOT = b"..         "


def _date(d):
    return 1 <= d & 31 and 1 <= d >> 5 & 15 <= 12


def fat_entry(e, clusters):
    """Whether 32 bytes are an entry as FAT drivers write them."""
    attr = e[11]
    if attr == 0x0F:
        return e[12] == 0 and e[26:28] == b"\0\0" and (
            e[0] == 0xE5 or 1 <= e[0] & 0x3F <= 20 and not e[0] & 0x80)
    start = struct.unpack_from("<H", e, 26)[0] \
        | struct.unpack_from("<H", e, 20)[0] << 16
    size, = struct.unpack_from("<I", e, 28)
    made, read = struct.unpack_from("<HH", e, 16)
    changed, = struct.unpack_from("<H", e, 24)
    if attr & 0xC0 or e[12] & 0xE7 or attr & 0x18 == 0x18 \
            or any(b < 0x20 or b in b'"*+,/:;<=>?[\\]|' or 0x61 <= b <= 0x7A
                   for b in e[1:11]) \
            or e[0] < 0x20 and e[0] != 5 or e[0] == 0x20 or e[8:11] == b"   " \
            and e[1:8] == b"       " and e[0] == 0xE5:
        return False
    return ((not changed or _date(changed)) and (not made or _date(made))
            and (not read or _date(read))
            and (not start or 2 <= start < clusters + 2)
            and (bool(start) or not size) and not (attr & 0x10 and size))


def fat_kind(fs, cluster, head):
    """What a free FAT cluster is, by its first sector: "start" of a folder,
    "part" of one, "rest" when that is only so if a folder ends just before it
    (its entries carry no dates, as from a device without a clock), or None."""
    if head[:11] == DOT:
        dot = fs._dot_entry(cluster)
        return "start" if dot and dot[0] == cluster else None
    if not head or head[0] == 0:
        return None
    seen = dated = 0
    for i in range(0, len(head) - 31, 32):
        e = head[i:i + 32]
        if e[0] == 0:
            if any(head[i:]):
                return None
            break
        if not fat_entry(e, fs.cluster_count):
            return None
        if e[11] != 0x0F:
            seen += 1
            dated += any(e[24:26])
    return ("part" if dated == seen else "rest") if seen else None


def exfat_kind(fs, cluster, head):
    """The same for exFAT, where a folder's start looks like the rest."""
    i = 0
    while i < len(head) - 95:
        t = head[i] & 0x7F
        if t == 5 and 2 <= head[i + 1] <= 18 and head[i + 32] & 0x7F == 0x40:
            whole = head[i:i + 32 * (head[i + 1] + 1)]
            if len(whole) < 32 * (head[i + 1] + 1):
                whole = fs.source.read_at(
                    fs.cluster_offset(cluster) + i, 32 * (head[i + 1] + 1))
            if len(whole) == 32 * (head[i + 1] + 1) and fs._checksum_ok(whole):
                return "start" if i == 0 else "part"
            return None
        if t not in (0x40, 0x41):       # what is left of a set before it
            return None
        i += 32
    return None


def ends(data):
    """Whether a folder's last cluster is this one."""
    return any(data[i] == 0 for i in range(0, len(data) - 31, 32))


def find(fs, free, listed, kind, progress=None):
    """{first cluster: [clusters]} of the folders in the clusters `free` (in
    order) that are not in `listed`, the first clusters of those that are."""
    out, last = {}, None
    free = [c for c in free if c not in listed]
    for n, c in enumerate(free):
        if progress is not None and not n & 1023:
            progress(n / len(free))
        head = fs.source.read_at(fs.cluster_offset(c), 512)
        what = kind(fs, c, head) if any(head[:32]) else None
        if what is None:
            last = None
            continue
        data = fs.source.read_at(fs.cluster_offset(c), fs.cluster_size)
        # A folder that has grown goes on in the next cluster, if that was
        # free then; nothing else says where.
        if last is not None and out[last][-1] == c - 1 and (
                what != "start" or fs.name == "exFAT"):
            out[last].append(c)
        elif what == "rest":
            last = None
            continue
        else:
            out[c] = [c]
            last = c
        if ends(data):
            last = None
    return out


def tops(fs, found, children):
    """The folders of `found` that none of the others lists."""
    inner = set()
    for c in found:
        inner.update(k for k in children(c) if k != c)
    left = [c for c in found if c not in inner]
    # Two that list each other, and nothing else that lists either.
    seen, stack = set(), list(left)
    while True:
        while stack:
            c = stack.pop()
            if c not in seen:
                seen.add(c)
                stack.extend(k for k in children(c) if k in found)
        rest = next((c for c in found if c not in seen), None)
        if rest is None:
            return left
        left.append(rest)
        stack.append(rest)


class Lost(object):
    """What FatFS and ExfatFS share of this."""
    _lost = None                # the top folders found, once looked for
    lost_store = None           # (read, write) of what an earlier look found
    lost_pending = False        # whether it is being looked for
    lost_label = "Looking for folders that nothing names"
    lost_detail = "One pass over the free clusters."
    _lost_dirs = {}             # {first cluster: [clusters]}

    def _init_lost(self):
        self._lost_lock = threading.Lock()
        self._gone_at, self._live_at = {}, {}   # first cluster -> path(s)

    def _note_dir(self, cluster, path, deleted):
        """Remember which folder was listed to start at a cluster."""
        if deleted:
            self._gone_at.setdefault(cluster, set()).add(path)
        else:
            self._live_at[cluster] = path

    def _taken(self, cluster, path):
        """Where the folder is that has the clusters of a deleted one now,
        or None."""
        now = self._live_at.get(cluster)
        return now if now is not None and now != path and \
            path in self._gone_at.get(cluster, ()) else None

    def find_lost(self, progress=None):
        with self._lost_lock:
            return self._find_lost(progress)

    def _find_lost(self, progress):
        """Go through the free clusters for folders nothing names. It reads
        a sector of each, so it is done when the volume is walked, or when
        asked for, and not when it is opened."""
        if self._lost is not None:
            return self._lost
        top = self.root_node or 0
        # Deleted folders last: their clusters can be a new folder's by now.
        listed, stack, later = set(), [(top, "/")], []
        while stack or later:
            c, path = (stack or later).pop()
            if c in listed:
                continue
            listed.add(c)
            for e in self.listdir(c, path):
                if e["is_dir"] and e["start_cluster"]:
                    (later if e["deleted"] else stack).append(
                        (e["start_cluster"], e["path"]))
        kept = self.lost_store[0]() if self.lost_store else None
        if kept is None:
            found = find(self, self._free_clusters(), listed,
                         self._lost_kind, progress)
            if self.lost_store:
                self.lost_store[1](sorted((c, len(run))
                                          for c, run in found.items()))
        else:
            found = {c: list(range(c, c + n)) for c, n in kept
                     if 2 <= c and c + n <= self.cluster_count + 2}
        self._lost_dirs = found
        self._deleted_dirs.update(found)
        self._lost = tops(self, found, lambda c: [
            e["start_cluster"] for e in self.listdir(c, "/" + NAME)
            if e["is_dir"] and e["start_cluster"]])
        return self._lost

    def _lost_entry(self, name, path, cluster, deleted):
        return {
            "name": name, "short_name": name,
            "path": path.rstrip("/") + "/" + name, "is_dir": True,
            "deleted": deleted, "size": 0, "valid_size": 0,
            "start_cluster": cluster, "contiguous": True, "created": None,
            "modified": None, "accessed": None, "attributes": [],
            "entry_offset": None, "made": True,
            "id": "lost:%d" % cluster}

    def _lost_top(self, path):
        """The folder made for them, in the volume's top folder."""
        return [self._lost_entry(NAME, path, NODE, False)] \
            if self._lost or self._lost is None and self.lost_pending \
            else []

    def _lost_list(self, path):
        return [self._lost_entry("Folder at cluster %d" % c, path, c, True)
                for c in self._lost or ()]

    def _lost_stat(self, entry):
        if entry["start_cluster"] == NODE:
            return {"filesystem": self.name, "note": NOTE}
        at = self.cluster_offset(entry["start_cluster"])
        part = self.name != "exFAT" and self.source.read_at(at, 11) != DOT
        return {"filesystem": self.name,
                "note": PART_NOTE if part else FOLDER_NOTE,
                "cluster_size": self.cluster_size,
                "record_offset": at}

    def _lost_data(self, cluster):
        """(what is in a lost folder, where it is), or None."""
        clusters = self._lost_dirs.get(cluster)
        if not clusters:
            return None
        at = self.cluster_offset(cluster)
        return self.source.read_at(at, len(clusters) * self.cluster_size), at
