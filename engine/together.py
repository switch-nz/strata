"""Volumes spread over several disks that are each encrypted, or some of them.

An installer often encrypts every disk by itself and then puts one LVM volume
group or one Btrfs volume over all of them. What is inside can be found only
once the disks are unlocked, one after another, so this is done anew each
time one is. Disks that are not encrypted can belong to it too. The disks have
to be in one image, or opened as one."""

import struct

from . import lvm, volume
from .fs import btrfsdisks

STEP = 1 << 20              # each begins on a multiple of it
SECTOR = 512


class Inner(object):
    """The decrypted bytes of one unlocked volume. `group` says what it
    belongs to, None if to nothing that can be spread."""

    encrypted = True

    def __init__(self, layout, part, reader):
        self.layout, self.part, self.reader = layout, part, reader
        self.size, self.offset = reader.size, part["offset"]
        self.bytes_per_sector = getattr(reader, "bytes_per_sector", 512)
        self.read_at = reader.read_at
        self.group = self.device = None
        kind = volume.probe_vbr(reader, 0)
        try:
            if kind == "LVM2":
                p = lvm.Physical(reader, 0, reader.size)
                if p.group is not None:
                    self.group = "LVM2", str(p.group.get("id"))
            elif kind == "Btrfs":
                d = btrfsdisks.device(self, part)
                if d is not None and d.count > 1:
                    self.group, self.device = ("Btrfs", d.fsid), d
        except (lvm.LvmError, struct.error, RecursionError):
            pass

    def place(self, offset):
        """(where a byte is in the image, how many follow it there)."""
        here = volume._locate(self.layout, self.offset, offset)
        return here and (here[0], min(here[1], self.size - offset))


def not_encrypted(layout):
    """[Inner] of the disks of LVM and Btrfs that could be read all along."""
    out = []
    for part, reader in layout.plain.values():
        one = Inner(layout, dict(part), reader)
        one.encrypted = False
        out.append(one)
    return out


def listed_from(layout, one):
    """What was listed from a disk that is not encrypted, by itself: its own
    entry first."""
    lo, hi = one.offset, one.offset + one.size
    return [p for p in layout["partitions"] if p["offset"] == lo] + [
        p for p in layout["partitions"] if one.group[0] == "LVM2" and
        p.get("lvm") and lo < p["offset"] < hi and
        p.get("inside") is None and not p.get("across")]


def take_out(layout, one):
    """Put a disk that is not encrypted back to how it was before the part of
    a volume on it was read, for all of the volume to be read."""
    was = listed_from(layout, one)
    layout.aside[one.offset] = [
        (p, layout.regions.pop(p["offset"], None)) for p in was]
    gone = {id(p) for p in was[1:]}
    layout["partitions"] = [one.part if p is was[0] else p
                            for p in layout["partitions"]
                            if id(p) not in gone]
    if one.part.get("pieces"):
        layout.regions[one.offset] = one.reader


def put_back(layout, offset):
    """Undo take_out. Returns where the volumes put back are."""
    was = layout.aside.pop(offset, None)
    if not was:
        return []
    layout.regions.pop(offset, None)
    layout["partitions"] = [
        q for p in layout["partitions"]
        for q in ([w[0] for w in was] if p["offset"] == offset else [p])]
    for p, reader in was:
        if reader is not None:
            layout.regions[p["offset"]] = reader
    return [p["offset"] for p, _ in was]


class Joined(object):
    """The decrypted bytes of several volumes, one after another."""

    def __init__(self, inners):
        self.inners, self.starts, at = inners, [], 0
        for i in inners:
            self.starts.append(at)
            self.size = at + i.size
            at += -(-i.size // STEP) * STEP
        self.bytes_per_sector = inners[0].bytes_per_sector

    def _at(self, offset):
        n = max((k for k, at in enumerate(self.starts) if at <= offset),
                default=0)
        return self.inners[n], offset - self.starts[n]

    def read_at(self, offset, length):
        out = bytearray()
        length = min(length, self.size - offset)
        if offset < 0:
            return b""
        while length > len(out):
            one, at = self._at(offset + len(out))
            want = min(length - len(out), max(0, one.size - at))
            if not want:                            # between two of them
                gap = STEP - at % STEP
                out += bytes(min(gap, length - len(out)))
                continue
            got = one.read_at(at, want)
            out += got
            if len(got) < want:
                break                   # a cut image: never close up the hole
        return bytes(out)

    def place(self, offset):
        if not 0 <= offset < self.size:
            return None
        one, at = self._at(offset)
        return one.place(at) if at < one.size else None

    def position(self, offset):
        here = self.place(offset)
        return here and here[0]


def of_one_group(inners, new):
    """Those of `inners` that hold parts of what `new` holds a part of, `new`
    among them; empty if it is on its own."""
    if new.group is None:
        return []
    out = [i for i in inners if i.group == new.group]
    # Two copies of one device are not two devices.
    many = len(out) > 1 and (new.device is None or btrfsdisks.groups(
        [i.device for i in out]))
    return out if many else []


def open_all(layout, inners):
    """List the volumes that `inners`, all of one group, hold together."""
    for i in inners:
        if i.encrypted:
            layout.locked.setdefault(i.offset, dict(i.part))
        else:
            take_out(layout, i)
    if inners[0].group[0] == "LVM2":
        return volume.open_lvm(Joined(inners), layout, together=True)
    used, twice = btrfsdisks.groups([i.device for i in inners])[0]
    reader = btrfsdisks.Devices(used, used[0].title)
    first = used[0].part
    taken = {p["offset"] for p in layout["partitions"]}
    at = reader.position(0)
    while at in taken:
        at += SECTOR
    label = volume.volume_label(reader, 0, "Btrfs")
    title = "Btrfs volume %s" % (label or used[0].fsid.hex()[:8])
    entry = {
        "scheme": "-", "slot": title, "type": "Btrfs volume",
        "type_id": "-", "name": title, "label": label, "detected": "Btrfs",
        "offset": at, "size": reader.size, "allocated": True,
        "start_sector": at // SECTOR, "sector_count": reader.size // SECTOR,
        "pieces": len(used), "shared": True,
        "across": [i.offset for i in inners],
        "note": " ".join(volume.btrfs_notes(used, twice, reader))}
    layout.regions[at] = reader
    for d in used + twice:
        # Not a volume to open or search: that is the one listed after it.
        d.part["container"] = True
        _say(d.part, "It holds device %d of a Btrfs volume, listed as %s." % (
            d.devid, title) if d not in twice else
            "It holds another copy of device %d of the Btrfs volume listed as "
            "%s. It is not used." % (d.devid, title))
    here = next(n for n, p in enumerate(layout["partitions"]) if p is first)
    layout["partitions"].insert(here + 1, entry)
    return True


def say_alone(layout, one):
    """Say of a device of a spread Btrfs volume that the others are not
    unlocked, or not here."""
    if one.device is None:
        return False
    layout.locked.setdefault(one.offset, dict(one.part))
    _say(one.part, "It holds device %d of a Btrfs volume that is spread over "
         "%d devices. To read all of it, unlock the others too; if they are "
         "on other disks, open the images of all of them as one, as \"LVM "
         "disks\" in the RAID dialog." % (one.device.devid, one.device.count))
    return True


def _say(part, text):
    part["note"] = "%s %s" % (part["note"], text) if part.get("note") \
        else text


def offer(paths, opener, known, incomplete=()):
    """What mdraid.look says of several images that hold encrypted volumes
    and are in no set in `known`, [a definition's member paths]. The members
    in `incomplete` hold parts of volumes with others that were not found, so
    one of those can be encrypted."""
    found = []
    for path in paths:
        if any(path in one for one in known):
            continue
        img = opener(path)
        try:
            kinds = {p.get("detected") for p in
                     volume.scan(img)["partitions"]}
        finally:
            getattr(img, "close", lambda: None)()
        if "LUKS" in kinds:
            found.append(path)
    members = [{"path": p} for p in found]
    if found:
        members += [m for m in incomplete if m not in members]
    if len(members) < 2:
        return [], set()
    names = [p.replace("\\", "/").rsplit("/", 1)[-1] for p in found]
    more = len(members) - len(found)
    return [{
        "title": "%d disks with encrypted volumes" % len(found) if not more
        else "%d disk%s with encrypted volumes and %d with part of a volume "
             "whose other disks were not found" % (
                 len(found), "" if len(found) == 1 else "s", more),
        "definition": {"name": "Encrypted disks", "level": "lvm",
                       "members": members},
        "notes": ["Whether these belong together cannot be seen while they "
                  "are locked. Opened as one, each is unlocked by itself, and "
                  "an LVM volume group or a Btrfs volume that is spread over "
                  "them is listed as soon as its disks are."],
        "members": []}], set(names)
