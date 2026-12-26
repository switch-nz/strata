"""The devices of a Btrfs volume that is spread over several.

`Devices` reads those that are here one after another, as one space; BtrfsFS
(btrfs.py) is told where each starts in it, and does the striping, mirroring
and parity itself, since every chunk of a volume can have its own."""

import bisect
import struct

SUPER = 0x10000
MAGIC = b"_BHRfS_M"


class Device(object):
    """What the superblock of one device says of it."""
    __slots__ = ("fsid", "devid", "uuid", "generation", "count", "part",
                 "reader", "title",
                 "label")

    def __init__(self, sb, part, reader):
        self.fsid, self.uuid = sb[32:48], sb[267:283]
        self.generation, = struct.unpack_from("<Q", sb, 72)
        self.count, = struct.unpack_from("<Q", sb, 136)
        self.devid, = struct.unpack_from("<Q", sb, 201)
        self.part, self.reader = part, reader
        self.title = part["slot"]
        self.label = sb[299:555].split(b"\0")[0].decode("utf-8", "replace")


def device(reader, part):
    """The Device in a partition, or None."""
    sb = reader.read_at(SUPER, 4096)
    if len(sb) < 4096 or sb[64:72] != MAGIC or \
            struct.unpack_from("<Q", sb, 48)[0] != SUPER:
        return None
    return Device(sb, part, reader)


def groups(devices):
    """[(devices of one volume, the copies among them that are not used)] of
    the volumes that have more than one of their devices here. The newest
    device comes first."""
    by = {}
    for d in devices:
        if d.count > 1:
            by.setdefault(d.fsid, []).append(d)
    out = []
    for ds in by.values():
        used, twice = {}, []
        for d in sorted(ds, key=lambda d: (-d.generation, d.devid)):
            if d.devid in used:
                twice.append(d)
            else:
                used[d.devid] = d
        if len(used) > 1:
            out.append((list(used.values()), twice))
    return out


class Devices(object):
    """The bytes of several devices, one after another."""

    def __init__(self, devices, label=""):
        self.label, self.disks = label, devices
        self.starts, self.size = [], 0
        for d in devices:
            self.starts.append(self.size)
            self.size += d.reader.size
        self.bytes_per_sector = getattr(devices[0].reader,
                                        "bytes_per_sector", 512)
        # For BtrfsFS: {number of the device: where it starts}, those that
        # were not written last at the end.
        self.devices = {d.devid: at for d, at in zip(devices, self.starts)}
        self.stale = {d.devid for d in devices
                      if d.generation < devices[0].generation}

    def _find(self, offset):
        i = bisect.bisect_right(self.starts, offset) - 1
        return self.disks[i], offset - self.starts[i]

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size:
            return b""
        out = []
        while length > 0 and offset < self.size:
            d, at = self._find(offset)
            n = min(length, d.reader.size - at)
            got = d.reader.read_at(at, n)
            out.append(got)
            if len(got) < n:
                break                   # a cut image: never close up the hole
            offset += n
            length -= n
        return b"".join(out)

    def place(self, offset):
        """(where a byte is in the image, how many follow it there)."""
        if not 0 <= offset < self.size:
            return None
        d, at = self._find(offset)
        left = d.reader.size - at
        if hasattr(d.reader, "place"):          # itself in pieces
            here = d.reader.place(at)
            return here and (here[0], min(left, here[1]))
        return d.part["offset"] + at, left

    def position(self, offset):
        got = self.place(offset)
        return got and got[0]


def across(paths, opener):
    """The volumes with more than one device among the images at `paths`, as
    mdraid.sets returns them, the names of the images with one, and the
    members that hold volumes with devices that are not here."""
    from .. import volume
    found, where, names = [], {}, set()
    for path in paths:
        short = path.replace("\\", "/").rsplit("/", 1)[-1]
        img = opener(path)
        try:
            layout = volume.scan(img)
            for p in layout["partitions"]:
                if p.get("detected") != "Btrfs":
                    continue
                d = device(volume.region(img, layout, p), p)
                if d is not None and d.count > 1:
                    d.title = short
                    found.append(d)
                    where[id(d)] = path
                    names.add(short)
        finally:
            getattr(img, "close", lambda: None)()
    out, count = [], {}
    for d in found:
        count.setdefault(d.fsid, set()).add(d.devid)
    incomplete = [{"path": path} for path in dict.fromkeys(
        where[id(d)] for d in found if len(count[d.fsid]) < d.count)]
    for used, twice in groups(found):
        members = list(dict.fromkeys(where[id(d)] for d in sorted(
            used, key=lambda d: d.devid)))
        if len(members) < 2:
            continue                    # all in one image, which shows it
        notes = []
        first = used[0]
        if len(used) < first.count:
            notes.append(
                "%d of the volume's %d devices are not among these images. "
                "Files that need one cannot be read, unless the volume keeps "
                "a copy or parity of them elsewhere." % (
                    first.count - len(used), first.count))
        old = [d.title for d in used if d.generation < first.generation]
        if old:
            notes.append("Not written when the volume last was, so what only "
                         "it has can be out of date: %s." % ", ".join(old))
        if twice:
            notes.append("Another copy of a device that is here already, and "
                         "not used: %s." % ", ".join(d.title for d in twice))
        label = volume._clean_label(first.label) or first.fsid.hex()[:8]
        out.append({
            "title": "Btrfs volume %s, over %d devices" % (
                label, first.count),
            "definition": {"name": label[:80], "level": "btrfs",
                           "members": [{"path": m} for m in members]},
            "notes": notes, "members": []})
    return out, names, incomplete
