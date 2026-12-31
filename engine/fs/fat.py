import struct
import datetime

from array import array
import sys

from .damage import Damage, short_read
from . import fatlost, reused
from .ranges import read_runs

BROKEN = ("The file allocation table is damaged: what says where a file goes "
          "on leads nowhere, so the rest of the file, or of a folder's names, "
          "is missing here.")
MENDED = ("The first copy of the file allocation table is damaged. What it "
          "should say was taken from the second copy.")
NO_FOLDER = ("A folder's first cluster does not hold a folder: its files and "
             "folders are missing from the listing.")
AFTER_END = ("A folder holds more after the mark that ends it: a damaged mark, "
             "or old entries. What comes after it is not listed.")
BAD_ENTRY = ("A folder holds entries that make no sense, so that part of it "
             "is damaged: names are wrong or missing in it.")
LOST = ("%d of the clusters in use belong to no file or folder that is "
        "listed. A folder may be damaged, or the volume was not closed "
        "properly, and what was in them is not listed.")

def _garbage(e, clusters):
    """Whether a live short entry is nothing a FAT driver writes."""
    start = struct.unpack("<H", e[26:28])[0] \
        | struct.unpack("<H", e[20:22])[0] << 16
    return bool(e[11] & 0xC0 or any(b < 0x20 for b in e[1:11])
                or e[0] < 0x20 and e[0] != 0x05
                or not e[11] & 0x08 and (
                    start == 1 or start >= clusters + 2
                    or not start and struct.unpack("<I", e[28:32])[0]))

def _dos_time(date, time_, tenths=0):
    # FAT records local time and no zone, so no "Z": nothing says it is UTC.
    if date == 0:
        return None
    try:
        y = 1980 + ((date >> 9) & 0x7F)
        mo = (date >> 5) & 0x0F
        d = date & 0x1F
        h = (time_ >> 11) & 0x1F
        mi = (time_ >> 5) & 0x3F
        s = (time_ & 0x1F) * 2 + tenths // 100
        return datetime.datetime(y, mo, d, h, mi, min(s, 59)).isoformat()
    except ValueError:
        return None

def _lfn_checksum(short11):
    s = 0
    for c in short11:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s

# Characters a short (8.3) name may begin with.
_SHORT_FIRST = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~") \
    | set(range(0x80, 0x100))

def _lfn_belongs(lfn, short11, deleted):
    """Whether the long-name entries gathered before a short entry are its
    own. Each carries the checksum of the short name it was written for, so
    leftover entries from a deleted file are not pinned on whatever short
    entry now follows them."""
    sums = {c for _, _, c in lfn}
    if len(sums) != 1:
        return False
    want = sums.pop()
    if any((seq == 0xE5) != deleted for seq, _, _ in lfn):
        return False
    if not deleted:
        return _lfn_checksum(short11) == want
    # Deletion overwrote the short name's first byte. The checksum still
    # fixes it (each step is a bijection), so the long name belongs only if
    # the byte it implies is one a short name could begin with.
    rest = short11[1:]
    for first in _SHORT_FIRST:
        if _lfn_checksum(bytes([first]) + rest) == want:
            return True
    return False

def marked(boot):
    """Whether a boot sector says it is of a FAT volume."""
    return boot[54:62] in (b"FAT12   ", b"FAT16   ") or \
        boot[82:90] == b"FAT32   "


class FatFS(fatlost.Lost):
    name = "FAT"
    root_node = 0

    def __init__(self, source):
        self.source = source
        b = source.read_at(0, 512)
        if len(b) < 512:
            raise ValueError("Volume too small for a FAT boot sector.")
        self.bytes_per_sector = struct.unpack("<H", b[11:13])[0]
        self.sectors_per_cluster = b[13]
        self.reserved_sectors = struct.unpack("<H", b[14:16])[0]
        self.num_fats = b[16]
        self.root_entries = struct.unpack("<H", b[17:19])[0]
        total16 = struct.unpack("<H", b[19:21])[0]
        self.media = b[21]
        fat16_size = struct.unpack("<H", b[22:24])[0]
        total32 = struct.unpack("<I", b[32:36])[0]
        fat32_size = struct.unpack("<I", b[36:40])[0]

        if b[510:512] != b"\x55\xAA":
            raise ValueError("No boot signature; not a FAT volume.")
        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            raise ValueError("Implausible bytes-per-sector: %d"
                             % self.bytes_per_sector)
        if self.sectors_per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128):
            raise ValueError("Implausible sectors-per-cluster: %d"
                             % self.sectors_per_cluster)
        if self.num_fats not in (1, 2):
            raise ValueError("Implausible FAT count: %d" % self.num_fats)
        if not self.reserved_sectors:
            raise ValueError("Zero reserved sectors.")
        if self.media != 0xF0 and self.media < 0xF8:
            raise ValueError("Implausible media descriptor: 0x%02X" % self.media)
        if not (fat16_size or fat32_size):
            raise ValueError("Zero-length FAT.")
        if not (total16 or total32):
            raise ValueError("Zero total sectors.")
        declared = (total16 or total32) * self.bytes_per_sector
        limit = getattr(source, "size", 0)

        self.fat_size = fat16_size or fat32_size
        self.total_sectors = total16 or total32
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster

        self.root_dir_sectors = ((self.root_entries * 32)
                                 + self.bytes_per_sector - 1) // self.bytes_per_sector
        self.first_data_sector = (self.reserved_sectors
                                  + self.num_fats * self.fat_size
                                  + self.root_dir_sectors)
        data_sectors = self.total_sectors - self.first_data_sector
        self.cluster_count = data_sectors // self.sectors_per_cluster

        if self.cluster_count < 4085:
            self.bits, self.name = 12, "FAT12"
        elif self.cluster_count < 65525:
            self.bits, self.name = 16, "FAT16"
        else:
            self.bits, self.name = 32, "FAT32"

        # A volume imaged without its last sectors is common.  It is still
        # read as long as its boot sector, FATs and (FAT12/16) root folder
        # are all there; anything stored in the missing part reads short,
        # and a finding says where the volume stops.
        self.findings = []
        self.missing_bytes = 0
        if limit and declared > limit:
            if limit < self.first_data_sector * self.bytes_per_sector:
                raise ValueError(
                    "Boot sector declares %d bytes but the volume is %d, "
                    "which ends before its data area begins."
                    % (declared, limit))
            self.missing_bytes = declared - limit
            missing_sectors = -(-self.missing_bytes // self.bytes_per_sector)
            first_lost = 2 + ((limit // self.bytes_per_sector
                               - self.first_data_sector)
                              // self.sectors_per_cluster)
            if first_lost > self.cluster_count + 1:
                where = ("The missing part lies after the last cluster, "
                         "so no file content is lost.")
            else:
                where = ("Content from cluster %d onwards is not in the "
                         "evidence, and any file stored there reads short."
                         % first_lost)
            self.findings.append(
                "The boot sector declares %d sectors, but the volume holds "
                "%d: the last %d sector%s %s missing, so it was imaged or "
                "partitioned short. %s"
                % (self.total_sectors, limit // self.bytes_per_sector,
                   missing_sectors, "" if missing_sectors == 1 else "s",
                   "is" if missing_sectors == 1 else "are", where))

        self.root_cluster = struct.unpack("<I", b[44:48])[0] if self.bits == 32 else 0
        self.data_offset = self.first_data_sector * self.bytes_per_sector
        self.label = b[43:54].decode("latin-1").strip() if self.bits != 32 else \
            b[71:82].decode("latin-1").strip()
        self._fat = self._fat2 = None
        self._use_checked = False
        self.damage = Damage()
        # FAT32 can have one copy of the table in use and not the other.
        flags = struct.unpack("<H", b[40:42])[0] if self.bits == 32 else 0
        self._active_fat, self._mirrored = 0, self.num_fats == 2
        if flags & 0x80 and flags & 0x0F < self.num_fats:
            self._active_fat, self._mirrored = flags & 0x0F, False
        # First clusters of the deleted and of the live folders listed so
        # far (a folder is only ever opened after its parent was listed).
        self._deleted_dirs, self._live_dirs = set(), set()
        self._init_lost()
        self._runs = {}
        self.label = self._root_label() or self.label

    def _root_label(self):
        """The volume label Windows shows: the label entry in the root
        folder. The boot sector's copy is only written by a format, and
        Windows writes "NO NAME" there whatever the volume is called."""
        try:
            data, _ = self._read_dir_bytes(0)
        except Exception:
            return ""
        for i in range(0, len(data) - 31, 32):
            e = data[i:i + 32]
            if e[0] == 0x00:
                break
            if e[0] != 0xE5 and e[11] != 0x0F and e[11] & 0x18 == 0x08:
                return e[:11].decode("latin-1").strip()
        return ""

    def _load_fat(self):
        if self._fat is None:
            size = self.fat_size * self.bytes_per_sector
            at = self.reserved_sectors * self.bytes_per_sector
            fat = self.source.read_at(at + self._active_fat * size, size)
            if self._mirrored:
                other = self.source.read_at(at + size, size)
                if other != fat:
                    step = self.bytes_per_sector
                    bad = [k // step for k in range(0, len(fat), step)
                           if fat[k:k + step] != other[k:k + step]]
                    self.damage.add(
                        "The two copies of the file allocation table differ "
                        "in %d of %d sectors, first in sector %d of them. "
                        "The first copy was used wherever it makes sense; if "
                        "it is the wrong one, files read wrong or short."
                        % (len(bad), self.fat_size, bad[0]))
                    self._fat2 = other
            self._fat = fat
        return self._fat

    def _next(self, c):
        """The table's entry for cluster `c` of a file or folder that is
        there. One that is free or leads outside the volume cannot be right,
        so the second copy of the table is asked too."""
        def fits(v):
            return self._eoc(v) or 2 <= v < self.cluster_count + 2
        v = self._fat_entry(c)
        if fits(v):
            return v
        if self._fat2 is not None:
            v = self._fat_entry(c, self._fat2)
            if fits(v):
                self.damage.add(MENDED, "cluster %d" % c)
                return v
        self.damage.add(BROKEN, "cluster %d" % c)
        return 0

    def _fat_entry(self, n, fat=None):
        fat = fat or self._load_fat()
        if self.bits == 12:
            i = n + (n // 2)
            if i + 1 >= len(fat):
                return 0x0FFF
            v = fat[i] | (fat[i + 1] << 8)
            return (v >> 4) if (n & 1) else (v & 0x0FFF)
        if self.bits == 16:
            i = n * 2
            return struct.unpack("<H", fat[i:i + 2])[0] if i + 2 <= len(fat) else 0xFFFF
        i = n * 4
        return (struct.unpack("<I", fat[i:i + 4])[0] & 0x0FFFFFFF) \
            if i + 4 <= len(fat) else 0x0FFFFFFF

    def _eoc(self, v):
        return v >= {12: 0x0FF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[self.bits]

    def cluster_offset(self, n):
        return ((self.first_data_sector + (n - 2) * self.sectors_per_cluster)
                * self.bytes_per_sector)

    def chain(self, start, max_clusters=1 << 22):
        out = []
        seen = set()
        c = start
        while 2 <= c < self.cluster_count + 2 and c not in seen and len(out) < max_clusters:
            seen.add(c)
            out.append(c)
            nxt = self._next(c)
            if self._eoc(nxt) or nxt < 2:
                break
            c = nxt
        return out

    def _contiguous(self, start, size):
        # A deleted file's chain is released, so its clusters are assumed to
        # follow the start cluster, as read_file() reads them.
        need = max(1, (size + self.cluster_size - 1) // self.cluster_size)
        end = min(start + need, self.cluster_count + 2)
        return list(range(start, end)) if 2 <= start < end else []

    def _all_free(self, start, count):
        """Whether the FAT has `count` clusters from `start` on as free."""
        if start < 2 or start + count > self.cluster_count + 2:
            return False
        if self.bits != 32:
            return all(self._fat_entry(c) == 0
                       for c in range(start, start + count))
        got = self._load_fat()[start * 4:(start + count) * 4]
        # The top four bits of an entry are reserved, and not part of it.
        return len(got) == count * 4 and (
            not any(got) or all(self._fat_entry(c) == 0
                                for c in range(start, start + count)))

    def _in_use(self, entry):
        """How many of the clusters a deleted file is assumed to be in
        belong to something else now."""
        clusters = self._clusters(entry)
        if not clusters or self._all_free(clusters[0], len(clusters)):
            return 0
        return sum(1 for c in clusters if self._fat_entry(c) != 0)

    def _dot_entry(self, cluster):
        """(own first cluster, parent's) as the folder in `cluster` itself
        gives them in its "." and ".." entries, or None if no folder
        starts there."""
        b = self.source.read_at(self.cluster_offset(cluster), 64)
        if len(b) < 64 or b[:11] != b".          " or \
                b[32:43] != b"..         " or \
                not (b[11] & 0x10 and b[43] & 0x10):
            return None
        return tuple(struct.unpack("<H", b[k + 26:k + 28])[0]
                     | struct.unpack("<H", b[k + 20:k + 22])[0] << 16
                     for k in (0, 32))

    def _whole_cluster(self, low, is_dir, near, parent):
        """The first cluster of a deleted FAT32 entry that holds only the
        lower 16 bits of its number: Windows clears the upper half when it
        deletes. Returns (cluster, how many it could be, whether that is
        certain).

        A folder names its own first cluster in its "." entry, so it is
        found for certain while it has not been written over. A file has
        nothing of the kind: it can only have been where the cluster is
        free now, and of several such places the nearest to `near`, the
        entry before it in the folder, is the likeliest, as Windows hands
        out clusters in order. Whether the clusters after it are free too
        says less: a file can have been in pieces."""
        places = range(low, self.cluster_count + 2, 1 << 16)
        if low < 2:
            places = places[1:]
        if len(places) < 2:
            return low, 1, True
        if is_dir:
            found = [(c, d[1]) for c in places
                     for d in [self._dot_entry(c)] if d and d[0] == c]
            mine = [c for c, up in found if up == parent] or \
                [c for c, _ in found]
            if len(mine) == 1:
                return mine[0], 1, True
            return (mine[0] if mine else low), len(mine), False
        free = [c for c in places if self._fat_entry(c) == 0]
        if not free:
            return low, 0, False
        return min(free, key=lambda c: abs(c - near)), len(free), \
            len(free) == 1

    def _clusters(self, entry):
        if entry.get("deleted"):
            return self._contiguous(entry["start_cluster"], entry["size"])
        return self.chain(entry["start_cluster"])

    def runs(self, start_cluster, size, clusters=None):
        if clusters is None:
            clusters = self.chain(start_cluster)
        if not clusters:
            return []
        runs, run_start, run_len = [], clusters[0], 1
        for prev, cur in zip(clusters, clusters[1:]):
            if cur == prev + 1:
                run_len += 1
            else:
                runs.append((run_start, run_len))
                run_start, run_len = cur, 1
        runs.append((run_start, run_len))
        out, remaining = [], size
        for c, n in runs:
            length = n * self.cluster_size
            take = min(length, remaining) if remaining is not None else length
            out.append({"offset": self.cluster_offset(c), "length": length,
                        "used": take, "cluster": c, "clusters": n})
            remaining -= take
            if remaining <= 0:
                break
        return out

    def _read_dir_bytes(self, cluster):
        if cluster == 0 and self.bits != 32:
            off = (self.reserved_sectors + self.num_fats * self.fat_size) \
                * self.bytes_per_sector
            return self.source.read_at(off, self.root_dir_sectors
                                       * self.bytes_per_sector), off
        clusters = self.chain(cluster or self.root_cluster)
        buf = bytearray()
        first_off = self.cluster_offset(clusters[0]) if clusters else 0
        for c in clusters:
            buf += self.source.read_at(self.cluster_offset(c), self.cluster_size)
        return bytes(buf), first_off

    _lost_kind = staticmethod(fatlost.fat_kind)

    def _free_clusters(self):
        return [c for c in range(2, self.cluster_count + 2)
                if self._fat_entry(c) == 0]

    def listdir(self, cluster=0, path="/"):
        if cluster == fatlost.NODE:
            return self._lost_list(path)
        if self._taken(cluster, path):
            return []
        gone = cluster in self._deleted_dirs and \
            cluster not in self._live_dirs
        lost = self._lost_data(cluster)
        if lost:
            gone, (data, base) = True, lost
        elif gone:
            # Its clusters were let go. Unless a folder that says it starts
            # here is still there, they hold something else by now.
            base = self.cluster_offset(cluster)
            dot = self._dot_entry(cluster)
            data = self.source.read_at(base, self.cluster_size) \
                if dot and dot[0] == cluster else b""
        else:
            data, base = self._read_dir_bytes(cluster)
            where = "folder %s, cluster %d" % (path, cluster)
            if cluster not in (0, self.root_cluster) and \
                    data[:11] != b".          ":
                self.damage.add(NO_FOLDER, where)
        entries, lfn = [], []
        near = cluster or self.root_cluster
        for i in range(0, len(data) - 31, 32):
            e = data[i:i + 32]
            if e[0] == 0x00:
                if not gone and any(data[i + 32:]):
                    self.damage.add(AFTER_END, where)
                break
            attr = e[11]
            # Some systems clear the attributes of a deleted name's parts.
            # The zero bytes in it are in no short name.
            if attr == 0x0F or not attr and e[0] == 0xE5 \
                    and not any(e[2:11:2]) and e[26:28] == b"\0\0":
                seq = e[0]
                part = (e[1:11] + e[14:26] + e[28:32]).decode("utf-16-le", "replace")
                part = part.split("\uffff")[0].split("\x00")[0]
                if lfn and (seq & 0x40 and seq != 0xE5
                            or lfn[-1][2] != e[13]
                            or (lfn[-1][0] == 0xE5) != (seq == 0xE5)):
                    # A new name begins here: the entries gathered so far
                    # belong to no short entry.
                    lfn = []
                lfn.append((seq, part, e[13]))
                continue
            deleted = e[0] == 0xE5
            if not deleted and not gone and e[:2] not in (b". ", b"..") \
                    and _garbage(e, self.cluster_count):
                self.damage.add(BAD_ENTRY, where)
            # Windows NT and later store a name such as "readme.txt" as
            # README  TXT and set bit 0x08 (base) or 0x10 (extension) of
            # byte 12 to show that part in lower case.  bytes.lower() is
            # ASCII-only, as Windows' own handling of these flags is.
            base_raw, ext_raw = e[0:8], e[8:11]
            if e[12] & 0x08:
                base_raw = base_raw.lower()
            if e[12] & 0x10:
                ext_raw = ext_raw.lower()
            short = base_raw.decode("latin-1").rstrip()
            ext = ext_raw.decode("latin-1").rstrip()
            if deleted:
                short = "_" + short[1:]
            sname = short + ("." + ext if ext else "")
            long_name = ""
            if lfn and _lfn_belongs(lfn, e[0:11], deleted):
                if deleted:
                    # Deletion overwrites every sequence byte with 0xE5, so
                    # order comes from the layout instead: VFAT stores the
                    # parts last-first, immediately before the short entry.
                    parts = [p for _, p, _ in reversed(lfn)]
                else:
                    parts = [p for _, p, _ in sorted(
                        lfn, key=lambda x: x[0] & 0x3F)]
                long_name = "".join(parts)
            # Whether its name can have begun before what there is of a lost
            # folder.
            cut = lost and i == 32 * len(lfn) and not (
                lfn and lfn[0][0] != 0xE5 and lfn[0][0] & 0x40)
            lfn = []
            if sname in (".", "..") or attr & 0x08:
                continue
            start = (struct.unpack("<H", e[26:28])[0]
                     | (struct.unpack("<H", e[20:22])[0] << 16))
            size = struct.unpack("<I", e[28:32])[0]
            is_dir = bool(attr & 0x10)
            places, certain = 1, True
            if deleted and self.bits == 32 and start >> 16 == 0 \
                    and (is_dir or size):
                start, places, certain = self._whole_cluster(
                    start, is_dir, near,
                    0 if cluster in (0, self.root_cluster) else cluster)
            near = start or near
            # A folder is only deleted once it is empty, but Windows does
            # not always write that out: what a deleted folder still lists
            # as there is as deleted as the folder.
            deleted = deleted or gone
            if is_dir and start:
                (self._deleted_dirs if deleted else self._live_dirs).add(start)
            name = long_name or sname
            if is_dir and start:
                self._note_dir(start, path.rstrip("/") + "/" + name, deleted)
            entries.append({
                "name": name, "short_name": sname, "path": path.rstrip("/") + "/" + name,
                "is_dir": is_dir, "deleted": deleted, "size": 0 if is_dir else size,
                "start_cluster": start,
                "created": _dos_time(struct.unpack("<H", e[16:18])[0],
                                     struct.unpack("<H", e[14:16])[0], e[13]),
                "modified": _dos_time(struct.unpack("<H", e[24:26])[0],
                                      struct.unpack("<H", e[22:24])[0]),
                "accessed": _dos_time(struct.unpack("<H", e[18:20])[0], 0),
                "attributes": self._attrs(attr),
                "entry_offset": base + i,
                "id": "%d:%d" % (cluster, i),
            })
            if cut:
                entries[-1]["name_cut"] = True
            if places != 1 or not certain:
                entries[-1]["start_cluster_places"] = places
        if cluster in (0, self.root_cluster):
            entries += self._lost_top(path)
        return entries

    @staticmethod
    def _attrs(a):
        flags = [(0x01, "read-only"), (0x02, "hidden"), (0x04, "system"),
                 (0x10, "directory"), (0x20, "archive")]
        return [n for bit, n in flags if a & bit]

    def taken_by(self, entry, stream=""):
        clusters = self._clusters(entry) if entry["start_cluster"] else ()
        if not entry.get("deleted") or not clusters or \
                not entry["size"] or \
                self._in_use(entry) < len(clusters):
            return None
        return reused.by_place(
            self, self.runs(clusters[0], entry["size"], clusters),
            lambda: reused.listed(self, lambda e: self.chain(
                e["start_cluster"])), reused.moved(entry))

    def read_file(self, entry, max_bytes=None):
        size = entry["size"]
        if not entry["start_cluster"] or size == 0:
            return b""
        reused.refuse(self, entry)
        limit = size if max_bytes is None else min(size, max_bytes)
        out = bytearray()
        if entry.get("deleted"):
            need = (limit + self.cluster_size - 1) // self.cluster_size
            for k in range(need):
                out += self.source.read_at(
                    self.cluster_offset(entry["start_cluster"] + k),
                    self.cluster_size)
        else:
            for c in self.chain(entry["start_cluster"]):
                out += self.source.read_at(self.cluster_offset(c), self.cluster_size)
                if len(out) >= limit:
                    break
            short_read(self.damage, entry, len(out), limit)
        return bytes(out[:limit])

    def read_range(self, entry, off, length):
        size = entry["size"]
        if not entry["start_cluster"] or not size:
            return b""
        length = min(length, max(0, size - off))
        if length <= 0:
            return b""
        reused.refuse(self, entry)
        if entry.get("deleted"):
            return self.source.read_at(
                self.cluster_offset(entry["start_cluster"]) + off, length)
        # Kept, or a file read in pieces walks its whole chain for each.
        key = (entry["start_cluster"], size)
        runs = self._runs.get(key)
        if runs is None:
            if len(self._runs) >= 64:
                self._runs.clear()
            runs = self._runs[key] = self.runs(*key)
        got = read_runs(self.source, runs, off, length)
        short_read(self.damage, entry, len(got), length)
        return got

    def slack(self, entry):
        if entry["is_dir"] or not entry["start_cluster"] or not entry["size"]:
            return None
        clusters = self._clusters(entry)
        if len(clusters) * self.cluster_size < entry["size"]:
            return None   # cut short: the file's end, and its slack, is unknown
        used_in_last = entry["size"] % self.cluster_size
        if used_in_last == 0:
            return None
        last = clusters[entry["size"] // self.cluster_size]
        off = self.cluster_offset(last) + used_in_last
        return {"offset": off, "length": self.cluster_size - used_in_last}

    def stat(self, entry):
        if entry.get("made"):
            return self._lost_stat(entry)
        info = {"filesystem": self.name, "cluster_size": self.cluster_size}
        if entry.get("name_cut"):
            info["note"] = fatlost.CUT_NOTE
        if entry["is_dir"] and entry.get("start_cluster"):
            info["record_offset"] = self.cluster_offset(entry["start_cluster"])
            now = self._taken(entry["start_cluster"], entry["path"])
            if now:
                info["note"] = fatlost.TAKEN_NOTE % now
        if not entry["is_dir"] and entry["start_cluster"]:
            info["runs"] = self.runs(entry["start_cluster"], entry["size"],
                                     self._clusters(entry))
            info["slack"] = self.slack(entry)
            if not entry.get("deleted"):
                short_read(self.damage, entry, sum(
                    r["length"] for r in info["runs"]), entry["size"])
            if entry.get("deleted"):
                info["recovery"] = ("FAT chain released. Content assumed "
                                    "contiguous from the start cluster; "
                                    "verify before relying on it.")
                used = self._in_use(entry)
                if used:
                    info["recovery"] += (
                        " %d of those %d clusters belong to other files "
                        "now: the file was in pieces, or has been partly "
                        "or wholly written over."
                        % (used, len(self._clusters(entry))))
                places = entry.get("start_cluster_places")
                if places:
                    info["recovery"] += (
                        " Windows cleared the upper half of the start "
                        "cluster when it deleted the file, and %d places on "
                        "this volume fit what is left; the one nearest the "
                        "entry before it was taken." % places)
                elif places == 0:
                    info["recovery"] += (
                        " Windows cleared the upper half of the start "
                        "cluster when it deleted the file, and every place "
                        "that fits what is left is in use by other files, "
                        "so what is read here is not this file.")
                reused.tell(self, entry, info)
        return info

    def damage_texts(self):
        return list(self.findings) + self.damage.texts()

    def info(self):
        return {
            "type": self.name, "label": self.label,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "cluster_size": self.cluster_size,
            "cluster_count": self.cluster_count,
            "fat_count": self.num_fats, "fat_size_sectors": self.fat_size,
            "first_data_offset": self.first_data_sector * self.bytes_per_sector,
            "root_cluster": self.root_cluster,
            "missing_bytes": self.missing_bytes,
            "findings": list(self.findings),
            "damage": self.damage_texts(),
        }

    def check_use(self):
        """Note clusters the table has in use that nothing listed reaches.
        Asked after the whole volume was walked, as it walks it again."""
        if self._use_checked:
            return
        self._use_checked = True
        last = self.cluster_count + 2
        reached = bytearray(last)
        stack, seen = [(self.root_cluster, "/")], set()
        while stack:
            cluster, path = stack.pop()
            if cluster in seen:
                continue
            seen.add(cluster)
            for c in self.chain(cluster) if cluster else ():
                reached[c] = 1
            for e in self.listdir(cluster, path):
                if e["deleted"] or not e["start_cluster"]:
                    continue
                if e["is_dir"]:
                    stack.append((e["start_cluster"], e["path"]))
                else:
                    clusters = self.chain(e["start_cluster"])
                    for c in clusters:
                        reached[c] = 1
                    short_read(self.damage, e,
                               len(clusters) * self.cluster_size, e["size"])
        if self.bits == 32 and sys.byteorder == "little":
            fat = array("I", self._load_fat()[:last * 4])
        else:
            fat = [self._fat_entry(c) for c in range(last)]
        bad = {12: 0xFF7, 16: 0xFFF7, 32: 0x0FFFFFF7}[self.bits]
        mask = 0x0FFFFFFF if self.bits == 32 else 0xFFFF
        lost = sum(1 for v, r in zip(fat[2:], reached[2:])
                   if not r and v and v & mask not in (0, bad))
        if lost:
            self.damage.add(LOST % lost)

    def allocated_extents(self):
        out = []
        stack = [(0, "/")]
        seen = set()
        while stack:
            cluster, path = stack.pop()
            if cluster in seen:
                continue
            seen.add(cluster)
            try:
                entries = self.listdir(cluster, path)
            except Exception:
                continue
            for e in entries:
                if e["deleted"]:
                    continue
                if e["is_dir"]:
                    if e["start_cluster"]:
                        stack.append((e["start_cluster"], e["path"]))
                elif e["start_cluster"] and e["size"]:
                    for r in self.runs(e["start_cluster"], e["size"]):
                        out.append((r["offset"], r["offset"] + r["length"]))
        return out
