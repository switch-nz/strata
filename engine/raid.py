"""RAID 0, 1, 4, 5, 6 and 10 sets and linear ones (members one after another)
reassembled from member images, and ZFS pools, LVM volume groups, Windows
dynamic disks and Btrfs volumes of several devices.

A set is defined by an examiner (name, level, chunk size, layout, and
the members in slot order, each with the offset where the array's data starts
on it), checked here once, and stored whole in the case. Reading is a mapping
from the array's bytes to member bytes; nothing is written and nothing is
guessed: what the members hold is reported as observed (mirrors that differ,
parity that does not match), never as a verdict on the set.

Layout names and formulas follow Linux md:
  left-symmetric   parity moves from the last member backwards; data starts on
                   the member after parity and wraps (md's default)
  left-asymmetric  parity as above; data fills the other members in order
  right-symmetric  parity moves from the first member forwards; data wraps
  right-asymmetric parity as above; data fills the other members in order
  parity-last      parity always on the last member, as in RAID 4
  parity-first     parity always on the first member
RAID 6 has the first four, with its second parity on the member after the first;
the three of the DDF standard ("ddf-..."), which weigh the chunks for it in
another way; and all six with "-6" after the name, which are RAID 5 with the
second parity on a last member of its own. RAID 10 keeps copies of each chunk "near" (on the members after it),
"far" (one member on, in the next part of each disk) or "offset" (one member
on, in the next row).
Hardware controllers name these differently; the chunk placement is what
matters, and the definition says it explicitly.

A ZFS pool says itself on each device how it is put together, so its
definition is only the images, in any order (fs/zfsdisks.py). So do the disks
of an LVM volume group: they are read one after another, as one image, and
volume.scan lists the volumes over all of them. A member of one can itself be
a RAID set, as in a NAS with disks of different sizes, and so can a member of
another RAID set. Windows dynamic disks, whose own database says what is on
them, are read the same way, and so are the devices of a Btrfs volume."""

import hashlib
import io
import json
import os
import re
import struct
import threading

from . import verdict as verdict_mod
from .text import t as _t

ZFS = "zfs"
LVM = "lvm"
LDM = "ldm"
BTRFS = "btrfs"
SNAPSHOT = "snapshot"           # a state of a disk kept inside its own image
JOINED = (LVM, LDM, BTRFS)             # read one after another, as one image
OWN_WORD = (ZFS, SNAPSHOT) + JOINED           # these say themselves how they go together
LINEAR = "linear"
LEVELS = (0, 1, 4, 5, 6, 10, LINEAR, ZFS, LVM, LDM, BTRFS,
          SNAPSHOT)
LAYOUTS = ("left-symmetric", "left-asymmetric", "right-symmetric",
           "right-asymmetric")
# RAID 6 as the DDF standard for controllers has it, by the names of mdadm.
SIX_DDF = ("ddf-zero-restart", "ddf-N-restart", "ddf-N-continue")
FIVE_LAYOUTS = LAYOUTS + ("parity-last", "parity-first")
# RAID 5 with the second parity on a member of its own, the last: what Linux
# has while a RAID 5 becomes a RAID 6, or is left as.
SIX_AS_FIVE = tuple(name + "-6" for name in FIVE_LAYOUTS)
SIX_LAYOUTS = LAYOUTS + SIX_DDF + SIX_AS_FIVE
DEFAULT_LAYOUT = "left-symmetric"
TEN_LAYOUTS = tuple("%s=%d" % (kind, n) for kind in ("near", "far", "offset")
                    for n in (2, 3, 4))

# How Linux lays out RAID 0 over members of different sizes: past the end of
# the smallest, on the rest, counting rows from the start of the set (before
# Linux 3.14) or of that part of it.
ZONES = ("original", "alternate")

MIN_CHUNK = 512
MAX_CHUNK = 64 << 20
MAX_MEMBERS = 32
MAX_NAME = 80
MAX_DEEP = 3                    # sets inside sets
MAX_OFFSET = 1 << 50

# How much a consistency report lists; the counts are always complete.
MAX_REPORTED_RANGES = 20
SECTOR = 512
_BLOCK = 1 << 20
JOIN = 1 << 20                  # each disk of a volume group starts at one of these


class RaidError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice


# -- the definition -----------------------------------------------------------

def _bad(key, *args):
    raise ValueError(_t(key) % args if args else _t(key))


def _whole(v, what):
    if isinstance(v, bool) or not isinstance(v, int):
        _bad("raid.not_whole_number", what)
    return v


def clean_definition(d, inner=0):
    """A set definition as the client sent it, checked and normalised:
    {"name", "level", "chunk", "layout", "members": [{"path", "offset"}],
    "primary"}. A member with no path is a slot whose disk is missing, which
    RAID 4 and 5 (one), RAID 6 (two), RAID 1 (all but one) and RAID 10 (as long as
    a copy of each chunk is left) can be read without. Raises
    ValueError with a message an examiner can act on.

    A member of an LVM volume group or of a RAID set has a definition of its
    own in "set" where it is a RAID set instead of an image; `inner` says how
    many sets it is inside."""
    if not isinstance(d, dict):
        _bad("raid.not_object")
    name = d.get("name")
    if not isinstance(name, str):
        _bad("raid.name_missing")
    name = name.strip()
    if not name:
        _bad("raid.name_missing")
    if len(name) > MAX_NAME:
        _bad("raid.name_long", MAX_NAME)
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        _bad("raid.name_control")
    level = d.get("level")
    if isinstance(level, bool) or level not in LEVELS or \
            inner and level in OWN_WORD:
        _bad("raid.level_unknown", level)

    chunk = None
    if level in (0, 4, 5, 6, 10):
        chunk = _whole(d.get("chunk"), "chunk size")
        if not MIN_CHUNK <= chunk <= MAX_CHUNK or chunk % SECTOR:
            _bad("raid.chunk_range", MIN_CHUNK, MAX_CHUNK)

    layout = None
    if level in (5, 6, 10):
        layout = d.get("layout") or (TEN_LAYOUTS[0] if level == 10
                                     else DEFAULT_LAYOUT)
        if layout not in (TEN_LAYOUTS if level == 10 else FIVE_LAYOUTS
                          if level == 5 else SIX_LAYOUTS):
            _bad("raid.layout_unknown", layout)

    raw = d.get("members")
    if not isinstance(raw, list):
        _bad("raid.members_missing")
    if level in OWN_WORD:
        # Which device is missing is for the pool to say, not the examiner.
        raw = [m for m in raw if not isinstance(m, dict) or
               m.get("path") not in (None, "") or m.get("set") is not None]
    least = {0: 2, 1: 2, LINEAR: 2, 4: 3, 5: 3, 6: 4, 10: 2, ZFS: 1, LVM: 1, LDM: 1,
             BTRFS: 1, SNAPSHOT: 1}[level]
    if level == SNAPSHOT and (len(raw) != 1 or not isinstance(
            d.get("snapshot"), str) or not 0 < len(d["snapshot"]) <= 256):
        _bad("raid.snapshot_bad")
    if not least <= len(raw) <= MAX_MEMBERS:
        if level == ZFS:
            _bad("raid.zfs_member_count", MAX_MEMBERS)
        if level == LVM:
            _bad("raid.lvm_member_count", MAX_MEMBERS)
        if level == LDM:
            _bad("raid.ldm_member_count", MAX_MEMBERS)
        if level == BTRFS:
            _bad("raid.btrfs_member_count", MAX_MEMBERS)
        _bad("raid.member_count", title(level), least, MAX_MEMBERS)
    members, seen = [], set()
    for i, m in enumerate(raw, 1):
        if not isinstance(m, dict):
            _bad("raid.not_object")
        if m.get("set") is not None:
            if level in OWN_WORD and level != LVM or inner + 1 >= MAX_DEEP:
                _bad("raid.set_in_set", i)
            made = clean_definition(m["set"], inner=inner + 1)
            if made in [x.get("set") for x in members]:
                _bad("raid.member_twice", i, made["name"])
            members.append({"path": None, "offset": 0, "set": made})
            if level != LVM:
                _place(m, members[-1], i)
            continue
        path = m.get("path")
        off = m.get("offset", None if level == ZFS else 0)
        if off is None and level == ZFS:
            pass                        # looked for when the image is opened
        else:
            off = _whole(0 if off is None else off, "offset (member %d)" % i)
        if off is not None and not 0 <= off <= MAX_OFFSET:
            _bad("raid.offset_range", i, MAX_OFFSET)
        if level in JOINED or level == SNAPSHOT:
            off = 0                     # the whole disk is read
        if path in (None, ""):
            path = None
        else:
            if not isinstance(path, str) or "\x00" in path:
                _bad("raid.path_bad", i)
            path = os.path.abspath(path)
            key = os.path.normcase(path)
            if key in seen:
                _bad("raid.member_twice", i, os.path.basename(path))
            seen.add(key)
        members.append({"path": path, "offset": off})
        # Only where it is said, so that a definition that does not say it
        # is the same definition it was.
        if path is not None and level not in OWN_WORD:
            _place(m, members[-1], i)
    missing = [i for i, m in enumerate(members) if absent(m)]
    if level in (0, LINEAR) and missing:
        _bad("raid.raid0_missing")
    if level in (4, 5) and len(missing) > 1:
        _bad("raid.raid5_two_missing")
    if level == 6 and len(missing) > 2:
        _bad("raid.raid6_three_missing")
    if level == 10:
        if int(layout.partition("=")[2]) > len(members):
            _bad("raid.layout_copies", layout, len(members))
        if missing and not _ten_covered(layout, members):
            _bad("raid.raid10_missing")
    if level == 1 and len(missing) >= len(members):
        _bad("raid.no_member_present")

    primary = None
    if level == 1:
        primary = d.get("primary")
        if primary is None:
            primary = next(i for i, m in enumerate(members)
                           if not absent(m))
        primary = _whole(primary, "primary member")
        if not 0 <= primary < len(members) or absent(members[primary]):
            _bad("raid.primary_bad")
    out = {"name": name, "level": level, "chunk": chunk, "layout": layout,
           "members": members, "primary": primary}
    if level == 0 and d.get("zones") is not None:
        if d["zones"] not in ZONES:
            _bad("raid.layout_unknown", d["zones"])
        out["zones"] = d["zones"]
    if level == SNAPSHOT:
        out["snapshot"] = d["snapshot"]
    if d.get("size") is not None and level not in OWN_WORD:
        out["size"] = _whole(d["size"], "size")
        if out["size"] <= 0:
            _bad("raid.offset_range", 1, MAX_OFFSET)
    return out


def _place(m, out, i):
    """Where in member `i` the set's data is, checked."""
    out["offset"] = _whole(m.get("offset") or 0, "offset (member %d)" % i)
    if not 0 <= out["offset"] <= MAX_OFFSET:
        _bad("raid.offset_range", i, MAX_OFFSET)
    if m.get("length") is not None:
        out["length"] = _whole(m["length"], "length (member %d)" % i)
        if not 0 < out["length"] <= MAX_OFFSET:
            _bad("raid.offset_range", i, MAX_OFFSET)


def absent(member):
    """Whether a slot of a definition is that of a missing disk."""
    return member["path"] is None and not member.get("set")


def title(level):
    return "RAID %s" % level if isinstance(level, int) else "A linear set" \
        if level == LINEAR else level


def _ten_covered(layout, members):
    """Whether a copy of each chunk of a RAID 10 set is on a member there
    is."""
    near, far, _ = ten_layout(layout)
    n = len(members)
    return all(any(not absent(members[(c * near + i + f * near) % n])
                   for i in range(near) for f in range(far))
               for c in range(n))


def set_id(defn):
    """A name for the exhibit that is the same for the same definition and
    different for a different one, so the case and every cache keyed on it
    cannot mix two sets that happen to share a name. It is an identifier,
    not a file."""
    blob = json.dumps(defn, sort_keys=True).encode("utf-8")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", defn["name"])[:40].strip("_") or "set"
    return "strata-raid-%s-%s" % (hashlib.sha256(blob).hexdigest()[:12], safe)


def member_paths(defn):
    out = []
    for m in defn["members"]:
        # Two sets can each be on other partitions of the same disks.
        for p in member_paths(m["set"]) if m.get("set") else [m["path"]]:
            if p and p not in out:
                out.append(p)
    return out


def is_set_id(path):
    return isinstance(path, str) and path.startswith("strata-raid-") \
        and os.sep not in path and "/" not in path


# -- geometry -----------------------------------------------------------------

def parity_disk(layout, row, n):
    if layout.startswith("parity"):
        return n - 1 if layout == "parity-last" else 0
    if layout.startswith("left"):
        return (n - 1) - (row % n)
    return row % n


def data_disk(layout, row, k, n):
    """The member that holds data chunk `k` (0-based, within the row)."""
    pd = parity_disk(layout, row, n)
    if layout.endswith("symmetric") and not layout.endswith("asymmetric"):
        return (pd + 1 + k) % n
    return k if k < pd else k + 1


def six_parity(layout, row, n):
    """The members that hold P and Q in a row of RAID 6."""
    if layout in SIX_AS_FIVE:
        return parity_disk(layout[:-2], row, n - 1), n - 1
    if layout == "ddf-N-continue":
        p = n - 1 - row % n
        return p, (p - 1) % n
    if layout == "ddf-N-restart":
        p = n - 1 - (row + 1) % n
        return p, (p + 1) % n
    p = parity_disk(layout, row, n)
    return p, (p + 1) % n


def six_data(layout, row, k, n):
    """The member that holds data chunk `k` of a row of RAID 6."""
    if layout in SIX_AS_FIVE:
        return data_disk(layout[:-2], row, k, n - 1)
    p, q = six_parity(layout, row, n)
    if layout in ("left-symmetric", "right-symmetric"):
        return (p + 2 + k) % n
    if layout == "ddf-N-continue":
        return (p + 1 + k) % n
    return [i for i in range(n) if i not in (p, q)][k]


def six_power(layout, i, p, q, n):
    """Which power of 2 the chunk of member `i` is multiplied by for Q."""
    if layout in SIX_AS_FIVE:           # counted without the member with P
        return i - (i > p)
    return i if layout in SIX_DDF else (i - q - 1) % n


def _powers():
    out, v = [], 1
    for _ in range(255):
        out.append(v)
        v = v << 1 ^ (0x11D if v & 0x80 else 0)
    return out


# GF(2^8) as RAID 6 uses it, by the powers of 2.
_EXP = _powers()
_LOG = {v: i for i, v in enumerate(_EXP)}
_TIMES = {}


def _over(a, b):
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _times(c):
    """A table for bytes.translate that multiplies by `c`."""
    if c not in _TIMES:
        _TIMES[c] = bytes([0] + [_EXP[(_LOG[c] + _LOG[v]) % 255]
                                 for v in range(1, 256)])
    return _TIMES[c]


def ten_layout(layout):
    """(near copies, far copies, whether the far ones are in the next row) of
    a RAID 10 layout: "near=2", "far=2" or "offset=2"."""
    kind, _, copies = layout.partition("=")
    copies = int(copies)
    return (copies, 1, False) if kind == "near" else \
        (1, copies, kind == "offset")


def _human(n):
    for unit in ("bytes", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return "%d %s" % (n, unit) if unit == "bytes" else "%.1f %s" % (n, unit)
        n /= 1024.0


class RaidImage:
    """A set opened for reading. Only the array is exposed."""

    def __init__(self, definition, opener=None):
        self.definition = clean_definition(definition)
        d = self.definition
        self.label = d["name"]
        self.path = set_id(d)
        self.level = d["level"]
        self.chunk = d["chunk"]
        self.layout = "parity-last" if self.level == 4 else d["layout"]
        self.findings = []
        self._pos = 0
        self._lock = threading.Lock()
        self._reconstructed = 0
        self._short = False
        self._zones = []
        self.consistency = None
        self._members = []
        self.segment_paths = member_paths(d)
        if opener is None:
            from .ewf import open_image as opener
        try:
            for i, m in enumerate(d["members"]):
                self._members.append(
                    RaidImage(m["set"], opener) if m.get("set") else
                    self._open_member(i, m, opener))
            self._geometry()
            if d.get("size"):
                self.size = min(self.size, d["size"])
        except BaseException:
            self.close()
            raise
        self.stamp_path = self.segment_paths[0]
        self.stamp_extra = hashlib.sha256(json.dumps(
            d, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        for i, m in enumerate(self._members):
            if m is not None:
                self.bytes_per_sector = getattr(m, "bytes_per_sector", 512)
                break

    def _open_member(self, i, m, opener):
        if m["path"] is None:
            return None
        try:
            img = opener(m["path"])
        except Exception as exc:
            # A file that is not there, a folder, or something that is not an
            # image all come back as the reason it could not be read.
            raise RaidError(
                _t("raid.member_unreadable") % (
                    i + 1, os.path.basename(m["path"]),
                    _t("raid.member_locked") if hasattr(exc, "wrong") else
                    getattr(exc, "message", None) or str(exc)),
                "Every member of the set must be an image file that can be "
                "read.")
        if getattr(img, "size", 0) <= (m["offset"] or 0):
            getattr(img, "close", lambda: None)()
            raise RaidError(_t("raid.member_too_small") % (
                i + 1, os.path.basename(m["path"]), m["offset"]))
        return img

    def _pool(self):
        """The devices of a ZFS pool, put together from their labels."""
        from .fs import zfsdisks
        rows = []
        for i, (m, img) in enumerate(zip(self.definition["members"],
                                         self._members)):
            name = "Member %d (%s)" % (i + 1, os.path.basename(m["path"]))
            try:
                rows.append((name, zfsdisks.Device(img, m["offset"])))
            except (ValueError, struct.error) as exc:
                raise RaidError(_t("raid.zfs_member") % (name, exc))
        try:
            self.zfs_disks = zfsdisks.Disks(rows)
        except (ValueError, struct.error) as exc:
            raise RaidError(str(exc))
        self.findings += self.zfs_disks.findings
        self.size = self.zfs_disks.size
        self._starts = [d.offset for _, d in rows]
        self._per = None
        self._missing = None

    def _join(self):
        """The disks of a volume group, one after another. `joined` says
        where each starts, for volume.scan."""
        self.joined, at = [], 0
        for i, (m, img) in enumerate(zip(self.definition["members"],
                                         self._members)):
            name = m["set"]["name"] if m.get("set") else \
                os.path.basename(m["path"])
            self.joined.append((at, img, name))
            self.findings += ["Disk %d: %s" % (i + 1, f)
                              for f in getattr(img, "findings", None) or []]
            self.size = at + img.size
            at += -(-img.size // JOIN) * JOIN
        self._per = None
        self._missing = None

    def _go_back(self):
        """To the snapshot of the disk that the definition names."""
        img = self._members[0]
        name = os.path.basename(self.definition["members"][0]["path"])
        go = getattr(img, "open_snapshot", None)
        if go is None:
            raise RaidError(_t("raid.no_snapshots") % name)
        try:
            go(self.definition["snapshot"])
        except Exception as exc:
            if isinstance(exc, MemoryError):
                raise
            raise RaidError(_t("raid.member_unreadable") % (
                1, name, getattr(exc, "message", None) or str(exc)))
        self.size = img.size
        self._per = None
        self._missing = None

    def _read_joined(self, offset, length):
        out = bytearray()
        for at, img, _ in self.joined:
            if at >= offset + length:
                break
            lo = max(offset, at)
            n = min(offset + length, at + img.size) - lo
            if n > 0:
                out += bytes(lo - offset - len(out))    # between two disks
                got = img.read_at(lo - at, n)
                out += got + bytes(n - len(got))
        return bytes(out) + bytes(length - len(out))

    def _geometry(self):
        if self.level == ZFS:
            return self._pool()
        if self.level in JOINED:
            return self._join()
        if self.level == SNAPSHOT:
            return self._go_back()
        d = self.definition
        n = len(self._members)
        self._n = n
        usable = []
        for i, m in enumerate(self._members):
            if m is None:
                continue
            have = m.size - d["members"][i]["offset"]
            said = d["members"][i].get("length")
            if said is not None and said > have:
                self.findings.append(
                    "Member %d ends %s before the set does. What is missing "
                    "reads as zeros." % (i + 1, _human(said - have)))
            usable.append(have if said is None else said)
        if d.get("zones") and len(set(usable)) > 1:
            return self._zoned(usable)
        if min(usable) <= 0:
            raise RaidError(_t("raid.smaller_than_chunk"))
        if self.level == LINEAR:
            self._zones, self.size = [], 0
            for u in usable:
                self._zones.append((self.size, self.size + u))
                self.size += u
            self._per = self._missing = None
            return
        smallest = min(usable)
        if len(set(usable)) > 1:
            self.findings.append(
                "The members are not the same size after their data offsets "
                "(%s). The smallest sets the size of the array; the rest of "
                "each larger member is not part of it." % ", ".join(
                    _human(u) for u in usable))
        if self.level == 1:
            self._per = smallest
            self.size = smallest
            present = sum(1 for m in self._members if m is not None)
            if present < n:
                self.findings.append(
                    "%d of the %d mirror members are missing; the array is "
                    "read from the members present." % (n - present, n))
        else:
            c = self.chunk
            self._per = (smallest // c) * c
            if self._per <= 0:
                raise RaidError(_t("raid.smaller_than_chunk"))
            if self._per != smallest:
                self.findings.append(
                    "The last %s of the smallest member is less than a whole "
                    "chunk and is not part of the array." % _human(
                        smallest - self._per))
            data = n - {0: 0, 4: 1, 5: 1, 6: 2, 10: 0}[self.level]
            self.size = data * self._per
            if self.level == 10:
                self._ten()
            if self.level == 6:
                gone = [i + 1 for i, m in enumerate(self._members)
                        if m is None]
                if gone:
                    self.findings.append(
                        "Member%s missing. The chunks that would be on %s "
                        "rebuilt from the other members%s Every rebuilt range "
                        "is data the set no longer holds directly." % (
                            " %d is" % gone[0] if len(gone) == 1 else
                            "s %d and %d are" % tuple(gone),
                            "it are" if len(gone) == 1 else "them are",
                            "." if len(gone) == 1 else ", and with no "
                            "redundancy left nothing can be checked against "
                            "parity."))
            if self.level in (4, 5):
                gone = [i for i, m in enumerate(self._members) if m is None]
                self._missing = gone[0] if gone else None
                if self._missing is not None:
                    self.findings.append(
                        "Member %d is missing. The chunks that would be on "
                        "it are rebuilt by XOR from the other members, and "
                        "with no redundancy left nothing can be checked "
                        "against parity. Every rebuilt range is data the "
                        "set no longer holds directly." % (self._missing + 1))
        if not hasattr(self, "_missing"):
            self._missing = None

    def _ten(self):
        """RAID 10's size, and how far apart its far copies are, as Linux
        works them out."""
        self._near, self._far, offset = ten_layout(self.layout)
        c, n = self.chunk, self._n
        chunks = self._per // c // self._far * n // self._near
        self.size = chunks * c
        rows = -(-chunks * self._near * self._far // n)
        self._stride = c if offset else rows // self._far * c
        self._step = self._far if offset else 1
        gone = sum(1 for m in self._members if m is None)
        if gone:
            self.findings.append(
                "%d of the %d members are missing; each chunk is read from "
                "a member that has a copy of it." % (gone, n))

    def _copies(self, s):
        """[(member, where in it)] of each copy of chunk `s` of RAID 10."""
        n, c = self._n, self.chunk
        row, first = divmod(s * self._near, n)
        out = []
        for i in range(self._near):
            d = first + i
            at = (row + d // n) * self._step * c
            for f in range(self._far):
                out.append(((d % n + f * self._near) % n,
                            at + f * self._stride))
        return out

    def _zoned(self, usable):
        """RAID 0 over members of different sizes, as Linux reads it."""
        c = self.chunk
        usable = [u // c * c for u in usable]
        self._missing = None
        self._per = min(usable)
        if self._per <= 0:
            raise RaidError(_t("raid.smaller_than_chunk"))
        self._zones = []                # (start, end, start on each, members)
        at = below = 0
        for u in sorted(set(usable)):
            on = [i for i, n in enumerate(usable) if n >= u]
            self._zones.append((at, at + (u - below) * len(on), below, on))
            at += (u - below) * len(on)
            below = u
        self.size = at
        self.findings.append(
            "The members are not the same size (%s). Past the end of the "
            "smallest the set goes on over the larger ones, as Linux lays it "
            "out." % ", ".join(_human(u) for u in usable))

    # -- reading ---------------------------------------------------------

    def _read_member(self, i, at, length):
        m = self._members[i]
        got = m.read_at(self.definition["members"][i]["offset"] + at, length)
        if len(got) < length:
            with self._lock:
                if not self._short:
                    self._short = True
                    self.findings.append(
                        "Member %d ended before the array's size implied; "
                        "what is missing reads as zeros." % (i + 1))
            got = got + bytes(length - len(got))
        return got

    def _rebuild(self, at, length, skip, row=0):
        """What missing member `skip` held at `at`, from the others."""
        with self._lock:
            self._reconstructed += length
        if self.level == 6:
            return self._rebuild_six(at, length, skip, row)
        acc = 0
        for i, m in enumerate(self._members):
            if i == skip or m is None:
                continue
            acc ^= int.from_bytes(self._read_member(i, at, length), "big")
        return acc.to_bytes(length, "big")

    def _rebuild_six(self, at, length, x, row):
        """A data chunk of RAID 6. P is the XOR of the row's data; Q is its
        sum with each chunk multiplied by a power of 2 in GF(2^8), the powers
        counted from the member after Q."""
        n = self._n
        p, q = six_parity(self.layout, row, n)
        power = {i: _EXP[six_power(self.layout, i, p, q, n)] for i in range(n)
                 if i not in (p, q)}
        other = next((i for i in power
                      if i != x and self._members[i] is None), None)
        by_p = self._members[p] is not None
        by_q = not by_p or other is not None
        sum_p = sum_q = 0
        for i in power:
            if self._members[i] is None:
                continue
            d = self._read_member(i, at, length)
            sum_p ^= int.from_bytes(d, "big")
            if by_q:
                sum_q ^= int.from_bytes(d.translate(_times(power[i])), "big")
        if by_p:
            sum_p ^= int.from_bytes(self._read_member(p, at, length), "big")
        if by_q:
            sum_q ^= int.from_bytes(self._read_member(q, at, length), "big")
        if not by_q:
            return sum_p.to_bytes(length, "big")
        if other is None:                       # P is the other one missing
            return sum_q.to_bytes(length, "big").translate(
                _times(_over(1, power[x])))
        # Dx + Dy = sum_p and gx Dx + gy Dy = sum_q.
        both = int.from_bytes(sum_p.to_bytes(length, "big").translate(
            _times(power[other])), "big") ^ sum_q
        return both.to_bytes(length, "big").translate(
            _times(_over(1, power[x] ^ power[other])))

    def find(self, v):
        """(member, where in its part of the set, how many bytes follow it
        there, the row) of the array's byte at `v`."""
        if self.level == 1:
            return self.definition["primary"], v, self._per - v, 0
        if self.level == LINEAR:
            i, (start, end) = next(z for z in enumerate(self._zones)
                                   if v < z[1][1])
            return i, v - start, end - v, 0
        c = self.chunk
        s, within = divmod(v, c)
        n = c - within
        if self.level == 0 and self._zones:
            start, _, below, on = next(z for z in self._zones if v < z[1])
            row = (v - start) // (c * len(on))
            turn = s if self.definition["zones"] == "original" else \
                (v - start) // c
            return on[turn % len(on)], below + row * c + within, n, row
        if self.level == 0:
            row, disk = divmod(s, self._n)
        elif self.level == 10:
            disk, at = next((d, at) for d, at in self._copies(s)
                            if self._members[d] is not None)
            return disk, at + within, n, 0
        elif self.level == 6:
            row, k = divmod(s, self._n - 2)
            disk = six_data(self.layout, row, k, self._n)
        else:
            row, k = divmod(s, self._n - 1)
            disk = data_disk(self.layout, row, k, self._n)
        return disk, row * c + within, n, row

    def _segment(self, v, length):
        """(bytes, consumed) for the array's bytes at `v`, from one chunk of
        one member."""
        i, at, n, row = self.find(v)
        n = min(n, length)
        if self._members[i] is None:
            return self._rebuild(at, n, i, row), n
        return self._read_member(i, at, n), n

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        if self.level == ZFS:
            return self.zfs_disks.read_at(offset, length)
        if self.level == SNAPSHOT:
            return self._members[0].read_at(offset, length)
        if self.level in JOINED:
            return self._read_joined(offset, length)
        out = bytearray()
        while length > 0:
            data, n = self._segment(offset, length)
            out += data
            offset += n
            length -= n
        return bytes(out)

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = off
        elif whence == io.SEEK_CUR:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos

    def close(self):
        for m in self._members:
            closer = getattr(m, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception:
                    pass
        self._members = []

    def parent_paths(self):
        """The files this exhibit reads through: the case records them, and
        the saved file listing is checked against them."""
        out = list(self.segment_paths)
        if self.level == SNAPSHOT:
            out += [p for p in self._members[0].parent_paths()
                    if p not in out]
        return out

    # -- what the members hold, as observed --------------------------------

    def check_consistency(self, progress=None):
        """Compare what the members hold that should agree, and report what
        was found. A mirror's members should be identical; the chunks of a
        RAID 4 or 5 row should XOR to zero, those of RAID 6 agree with both of
        its parities, and the copies in RAID 10 be identical. Neither says which member is right, or
        that the set is wrong: a mismatch can come from a write in progress,
        a member that was out of date when it was taken, or a definition
        that does not match how the set was built. RAID 0 has nothing to
        compare, and a RAID 5 set missing a member has no redundancy left."""
        if self.level == 1 and sum(m is not None for m in self._members) > 1:
            r = self._check_mirror(progress)
        elif self.level == 10 and self._pairs():
            r = self._check_copies(progress)
        elif self.level in (4, 5, 6) and None not in self._members:
            r = self._check_parity(progress)
        else:
            r = {"kind": None, "summary": _t(
                "raid.snapshot_checked" if self.level == SNAPSHOT else
                "raid.zfs_checked" if self.level == ZFS else
                "raid.lvm_checked" if self.level in JOINED else
                "raid.nothing_to_compare")}
        self.consistency = r
        return r

    def _ranges(self, hits, limit):
        """Merge (start, end) hits that touch into ranges."""
        merged = []
        for a, b in hits:
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        return merged, [{"start": a, "end": b} for a, b in merged[:limit]]

    def _check_mirror(self, progress):
        primary = self.definition["primary"]
        others = [i for i, m in enumerate(self._members)
                  if m is not None and i != primary]
        hits, differing = [], set()
        pos = 0
        while pos < self._per:
            n = min(_BLOCK, self._per - pos)
            base = self._read_member(primary, pos, n)
            for i in others:
                other = self._read_member(i, pos, n)
                if other == base:
                    continue
                for s in range(0, n, SECTOR):
                    if other[s:s + SECTOR] != base[s:s + SECTOR]:
                        hits.append((pos + s, pos + min(s + SECTOR, n)))
                        differing.add(i + 1)
            pos += n
            if progress:
                progress(min(1.0, pos / float(self._per)))
        hits.sort()
        merged, listed = self._ranges(hits, MAX_REPORTED_RANGES)
        total = sum(b - a for a, b in merged)
        r = {"kind": "mirror", "checked_bytes": self._per,
             "members_compared": len(others) + 1,
             "differing_ranges": len(merged), "differing_bytes": total,
             "differing_members": sorted(differing), "ranges": listed,
             "listed_all": len(listed) == len(merged)}
        if not merged:
            r["summary"] = _t("raid.mirror_identical") % (
                len(others) + 1, _human(self._per))
        else:
            r["summary"] = _t("raid.mirror_differs") % (
                len(merged), _human(total), ", ".join(
                    str(i) for i in sorted(differing)), listed[0]["start"])
        return r

    def _pairs(self):
        """Whether any chunk has more than one copy to compare."""
        return any(sum(self._members[d] is not None
                       for d, _ in self._copies(s)) > 1
                   for s in range(self._n))

    def _check_copies(self, progress):
        c = self.chunk
        hits, differing = [], set()
        for s in range(self.size // c):
            have = [(d, self._read_member(d, at, c))
                    for d, at in self._copies(s)
                    if self._members[d] is not None]
            for d, data in have[1:]:
                if data != have[0][1]:
                    hits.append((s * c, (s + 1) * c))
                    differing.add(d + 1)
            if progress and s & 63 == 0:
                progress(s * c / float(self.size))
        merged, listed = self._ranges(hits, MAX_REPORTED_RANGES)
        total = sum(b - a for a, b in merged)
        r = {"kind": "mirror", "checked_bytes": self.size,
             "members_compared": sum(m is not None for m in self._members),
             "differing_ranges": len(merged), "differing_bytes": total,
             "differing_members": sorted(differing), "ranges": listed,
             "listed_all": len(listed) == len(merged)}
        r["summary"] = _t("raid.copies_identical") % _human(self.size) \
            if not merged else _t("raid.mirror_differs") % (
                len(merged), _human(total), ", ".join(
                    str(i) for i in sorted(differing)), listed[0]["start"])
        return r

    def _row_agrees(self, row):
        """Whether the parity of a row matches its data."""
        c, n = self.chunk, self._n
        d = [self._read_member(i, row * c, c) for i in range(n)]
        if self.level != 6:
            p = q = None
        else:
            p, q = six_parity(self.layout, row, n)
        acc = 0
        for i in range(n):
            if i != q:
                acc ^= int.from_bytes(d[i], "big")
        if acc or q is None:
            return not acc
        for i in range(n):
            if i not in (p, q):
                acc ^= int.from_bytes(d[i].translate(
                    _times(_EXP[six_power(self.layout, i, p, q, n)])), "big")
        return acc == int.from_bytes(d[q], "big")

    def _check_parity(self, progress):
        c, n = self.chunk, self._n
        rows = self._per // c
        bad = []
        for row in range(rows):
            if not self._row_agrees(row):
                bad.append(row)
            if progress and (row & 63 == 0 or row == rows - 1):
                progress((row + 1) / float(rows))
        span = c * (n - (2 if self.level == 6 else 1))
        merged, listed = self._ranges(
            [(r * span, (r + 1) * span) for r in bad], MAX_REPORTED_RANGES)
        r = {"kind": "parity", "rows_checked": rows,
             "rows_inconsistent": len(bad), "ranges": listed,
             "listed_all": len(listed) == len(merged)}
        if not bad:
            r["summary"] = _t("raid.parity_matches") % rows
        else:
            r["summary"] = _t("raid.parity_differs") % (
                len(bad), rows, listed[0]["start"])
        return r

    # -- the usual image surface -------------------------------------------

    def verify(self, progress=None):
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, _BLOCK)
            if not d:
                break
            md5.update(d)
            sha1.update(d)
            pos += len(d)
            if progress:
                progress(0.5 * pos / float(self.size))
        r = self.check_consistency(
            (lambda f: progress(0.5 + 0.5 * f)) if progress else None)
        note = r["summary"] if self.level == SNAPSHOT else \
            _t("raid.stores_no_hash") + " " + r["summary"]
        return verdict_mod.attach(
            {"computed_md5": md5.hexdigest(),
             "computed_sha1": sha1.hexdigest(),
             "stored_md5": None, "stored_sha1": None,
             "md5_match": None, "sha1_match": None, "note": note,
             "raid": r}, getattr(self, "findings", None))

    def _title(self):
        n = len(self._members)
        if self.level == SNAPSHOT:
            return "Snapshot in a %s" % self._members[0].info()["format"]
        if self.level == ZFS:
            return "ZFS pool %s (%s)" % (
                self.zfs_disks.name, "; ".join(self.zfs_disks.describe()))
        if self.level in JOINED:
            return "%s disks (%d, read one after another)" % (
                {LVM: "LVM", LDM: "Windows dynamic", BTRFS: "Btrfs"}[
                    self.level], n)
        if self.level == 0:
            return "RAID 0 (%d members, %s chunk)" % (n, _human(self.chunk))
        if self.level == 1:
            return "RAID 1 (%d members)" % n
        if self.level == LINEAR:
            return "Linear set (%d members, one after another)" % n
        return "RAID %d (%d members, %s chunk, %s)" % (
            self.level, n, _human(self.chunk), self.layout)

    def info(self):
        d = self.definition
        acq = {"set name": d["name"], "level": "ZFS pool"
               if self.level == ZFS else "LVM disks" if self.level == LVM
               else "Windows dynamic disks" if self.level == LDM
               else "Btrfs volume" if self.level == BTRFS
               else "linear" if self.level == LINEAR
               else "a snapshot kept inside a disk image"
               if self.level == SNAPSHOT
               else "RAID %d" % self.level,
               "members": len(d["members"]),
               "members present": sum(1 for m in d["members"]
                                      if not absent(m))}
        if self.chunk:
            acq["chunk size"] = self.chunk
        if self.layout:
            acq["layout"] = self.layout
        if self.level == 1:
            acq["read from"] = "member %d" % (d["primary"] + 1)
        if self.level == ZFS:
            acq["layout"] = "; ".join(self.zfs_disks.describe())
        elif self.level == SNAPSHOT:
            s = self._members[0].snapshot
            acq["snapshot"] = s["name"] or s["id"]
            acq["snapshot id"] = s["id"]
            acq["snapshot taken"] = s["taken"]
        elif self.level not in JOINED and self.level != LINEAR:
            acq["size per member used"] = self._per
        for i, m in enumerate(d["members"], 1):
            if self.level == ZFS:
                acq["member %d" % i] = "%s (data starts at %d)" % (
                    m["path"], self._starts[i - 1])
                continue
            if self.level == SNAPSHOT:
                acq["member 1"] = m["path"]
                continue
            if self.level in JOINED:
                acq["member %d" % i] = "%s (starts at 0x%X here)" % (
                    m["path"] or "%s: %s" % (
                        self._members[i - 1]._title(),
                        ", ".join(member_paths(m["set"]))),
                    self.joined[i - 1][0])
                continue
            acq["member %d" % i] = (
                "missing" if absent(m) else
                "%s (data starts at %d)" % (m["path"] or "%s: %s" % (
                    self._members[i - 1]._title(),
                    ", ".join(member_paths(m["set"]))), m["offset"]))
        if self.level in (4, 5, 6) and None in self._members:
            acq["bytes rebuilt from parity so far"] = self._reconstructed
        findings = list(self.findings)
        if self.level == SNAPSHOT:
            findings += self._members[0].info()["findings"]
        if self.consistency:
            findings.append(self.consistency["summary"])
        return {
            "format": self._title(),
            "raid": True,
            # The set's own name, not its members' files: the interface
            # titles an exhibit by it, and the members are listed under
            # acquisition.
            "segments": [d["name"]],
            "size": self.size,
            "sector_count": self.size // (getattr(self, "bytes_per_sector", 512) or 512),
            "bytes_per_sector": getattr(self, "bytes_per_sector", 512),
            "chunk_size": self.chunk or _BLOCK,
            "acquisition": acq,
            "findings": findings,
        }
