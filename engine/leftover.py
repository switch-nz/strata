"""Volumes that no partition table entry covers.

A partition that was deleted, or a table that was wiped, leaves the volumes
where they were. The space outside the partitions is looked at where volumes
usually start: at every sector of its first MiB, right after each volume found
and where DOS and later systems place the next one, at every MiB of its first
GiB, and at every GiB after that, up to 16 TiB. What starts there counts as a
volume only if its first record fits the space and, unless it is encrypted or a
container of other volumes, its root folder can be read. Volumes that start
elsewhere are found by search(), which reads all of that space and so runs only
when it is asked for."""

import struct

from . import lvm, mdraid
from .fs import erofs, ufs

MIB, GIB = 1 << 20, 1 << 30
LEAST = 16 << 10
FAR = 16 << 40          # an image can claim to be of any size

# What the first record of a volume has, and how far from its start.
SIGNS = ((b"NTFS    ", 3), (b"EXFAT   ", 3), (b"-FVE-FS-", 3),
         (b"LUKS\xba\xbe", 0), (b"FAT12   ", 54), (b"FAT16   ", 54),
         (b"FAT32   ", 82), (b"XFSB", 0), (b"\x53\xEF", 1080),
         (erofs.MAGIC, 1024),
         (b"H+\0\4", 1024), (b"HX\0\5", 1024), (b"NXSB", 32),
         (b"CS\x01\0", 88), (b"LABELONE", 0), (b"LABELONE", 512),
         (b"LABELONE", 1024), (b"LABELONE", 1536), (b"_BHRfS_M", 65600),
         (b"\x54\x19\x01\0", 9564), (b"\0\x01\x19\x54", 9564),
         (b"\x19\x01\x54\x19", 66908), (b"\x19\x54\x01\x19", 66908),
         (b"\x38\x20\x01\x19", 66908), (b"\x19\x01\x20\x38", 66908),
         (b"\xfc\x4e\x2b\xa9", 0), (b"\xfc\x4e\x2b\xa9", 4096))
CHUNK = 4 << 20

NOTE = ("No partition table entry covers this volume. The partition may have "
        "been deleted, or be left from an earlier layout of the disk.")


class _From(object):
    """An image from one place on."""

    def __init__(self, source, base, size):
        self.source, self.base, self.size = source, base, size
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512) or 512

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size:
            return b""
        return self.source.read_at(self.base + offset,
                                   min(length, self.size - offset))


def measure(src):
    """The size that a volume starting at the first byte of `src` gives
    itself: 0 when it gives none (it is encrypted), less than 0 when it is a
    container without files of its own, None when no volume starts there."""
    d = src.read_at(0, 2048)
    if len(d) < 2048:
        return None
    member = mdraid.superblock(src) if mdraid.at_start(src) else None
    if member is not None:
        return -(member.offset + member.length) or None
    boot = d[510:512] == b"\x55\xAA"
    sector, per, reserved, fats = struct.unpack_from("<HBHB", d, 11)
    if boot and d[3:11] == b"NTFS    ":
        # A boot sector has a copy at the end of the volume, from where the
        # file table would not be where it says.
        if per > 128:
            per = 1 << 256 - per
        total, table, mirror = struct.unpack_from("<QQQ", d, 40)
        if not any(src.read_at(n * per * sector, 4) in (b"FILE", b"BAAD")
                   for n in (table, mirror)):
            return None
        return (total + 1) * sector or None
    if boot and d[3:11] == b"EXFAT   ":
        if not 9 <= d[108] <= 12:
            return None
        return struct.unpack_from("<Q", d, 72)[0] << d[108] or None
    if d[3:11] == b"-FVE-FS-":
        return 0
    if d[:6] == b"LUKS\xba\xbe":
        return 0
    if boot and (d[54:59] == b"FAT12" or d[54:59] == b"FAT16"
                 or d[82:87] == b"FAT32"):
        if not per or not reserved or not fats:
            return None
        # FAT32 has a copy a few sectors on, from where the allocation table
        # would not be where it says.
        if src.read_at(reserved * sector, 2) != bytes((d[21], 0xFF)):
            return None
        total = struct.unpack_from("<H", d, 19)[0] or \
            struct.unpack_from("<I", d, 32)[0]
        return total * sector or None
    if d[:4] == b"XFSB":
        size, blocks = struct.unpack_from(">IQ", d, 4)
        # Every allocation group starts with a copy; the next record says
        # which group it is.
        step, = struct.unpack_from(">H", d, 102)
        group = src.read_at(step, 12)
        if group[:4] != b"XAGF" or group[8:12] != bytes(4):
            return None
        return size * blocks or None
    if d[1024:1028] == erofs.MAGIC:
        got = erofs.find(src)
        return got and got.size
    if d[1080:1082] == b"\x53\xEF":
        blocks, = struct.unpack_from("<I", d, 1024 + 4)
        shift, = struct.unpack_from("<I", d, 1024 + 24)
        group, = struct.unpack_from("<H", d, 1024 + 90)
        if shift > 6 or group:
            return None
        if struct.unpack_from("<I", d, 1024 + 96)[0] & 0x80:
            blocks |= struct.unpack_from("<I", d, 1024 + 0x150)[0] << 32
        return blocks * (1024 << shift) or None
    if d[1024:1028] in (b"H+\0\4", b"HX\0\5"):
        size, blocks = struct.unpack_from(">II", d, 1024 + 40)
        return size * blocks or None
    if d[32:36] == b"NXSB":
        size, blocks = struct.unpack_from("<IQ", d, 36)
        return size * blocks or None
    if d[88:90] == b"CS" and d[8:12] == b"\x01\x00\x10\x00":
        return -struct.unpack_from("<Q", d, 64)[0] or None
    if b"LABELONE" in d:
        at = lvm.label_at(src)
        if at is not None:
            head = src.read_at(at, 512)
            where, = struct.unpack_from("<I", head, 20)
            if where <= 472:
                return -struct.unpack_from("<Q", head, where + 32)[0] or None
        return None
    d = src.read_at(65536, 512)
    if d[64:72] == b"_BHRfS_M" and d[48:56] == struct.pack("<Q", 65536):
        return struct.unpack_from("<Q", d, 209)[0] or None
    got = ufs.find(src)
    if got:
        sb = got[0]
        # Each group has a copy of the first record; the next record says
        # which group it is.
        group = src.read_at(sb.start(0) * sb.fragment
                            + sb.group_at * sb.fragment, 16)
        if group[4:8] == struct.pack(sb.order + "I", ufs.GROUP_MAGIC) and \
                group[12:16] == bytes(4):
            return sb.size
    return None


def _opens(source, at, size):
    from .fs.ntfs import open_fs
    if source.read_at(at + 3, 8) == b"NTFS    ":
        return True             # its file table was found
    head = source.read_at(at, 65536)
    if head[32:36] == b"NXSB":
        from .fs.apfs import _object_ok         # its files can be encrypted
        size, = struct.unpack_from("<I", head, 36)
        return size >= 4096 and _object_ok(head[:size])
    try:
        fs = open_fs(_From(source, at, size))
        fs.listdir(fs.root_node, "/")
        return True
    except Exception:
        return False


def _places(start, end, sector):
    """Where a volume may start, in the space from `start` to `end`."""
    for n in (0, 1, 2, 63, 128, 2048):
        yield start + n * sector
    first = -(-start // MIB) * MIB
    for at in range(first, min(end, start + GIB), MIB):
        yield at
    for at in range(-(-start // GIB) * GIB, min(end, start + FAR), GIB):
        yield at
        yield at + MIB


def _volume(source, at, end):
    """(size, encrypted) of the volume at a place, or None. The size can be
    more than there is room for: then it was not looked into."""
    try:
        size = measure(_From(source, at, source.size - at))
    except (struct.error, IndexError):
        size = None
    if size is None:
        return None
    sure, size = size <= 0, abs(size)
    room = end - at
    sector = getattr(source, "bytes_per_sector", 512) or 512
    if size > room + sector:
        return size, False
    size = min(size, room)
    if size and size < LEAST or not sure and not _opens(source, at, size):
        return None
    return size, not size


def search(source, spans, progress=None):
    """Where volumes start in `spans`, [(start, end)], at whatever sector.
    All of it is read. A volume inside one that is found, such as a disk
    image kept as a file, is left out."""
    sector = getattr(source, "bytes_per_sector", 512) or 512
    total = max(1, sum(hi - lo for lo, hi in spans))
    out, done = [], 0
    for lo, hi in spans:
        at, covered = lo, lo
        while at < hi:
            raw = source.read_at(at, min(CHUNK, hi - at) + 7)
            if not raw:
                break
            places = set()
            for sign, off in SIGNS:
                # The same byte of each sector, then the few that fit.
                skip = off % sector
                each = raw[skip::sector]
                n = each.find(sign[:1])
                while n >= 0:
                    here = n * sector + skip
                    where = at + here - off
                    if where >= lo and here < CHUNK and \
                            raw[here:here + len(sign)] == sign:
                        places.add(where)
                    n = each.find(sign[:1], n + 1)
            for where in sorted(places):
                if where < covered or where + LEAST > hi or where in out:
                    continue
                got = _volume(source, where, hi)
                if got and got[0] <= hi - where:
                    out.append(where)
                    covered = where + max(got[0], sector)
            step = min(CHUNK, hi - at)
            at += step
            done += step
            if progress is not None:
                progress(min(1.0, done / float(total)), count=len(out))
    return out


def find(source, start, end, more=()):
    """[(where, size, encrypted)] of the volumes between two places, in order,
    and [(where, size)] of those that would end after it. `more`:
    places to look at besides the usual ones."""
    sector = getattr(source, "bytes_per_sector", 512) or 512
    out, over, seen = {}, [], set()

    def look(at, hi):
        if at in seen or at < start or at + LEAST > hi:
            return None
        seen.add(at)
        got = _volume(source, at, hi)
        if got and got[0] > hi - at:
            # FAT32 has a second first record 6 sectors on.
            if not over or at - over[-1][0] > 12 * sector:
                over.append((at, got[0]))
            return None
        return got

    lo = start
    while lo is not None:
        places = set(_places(lo, end, sector))
        if lo == start:
            places.update(range(start, start + MIB, sector))
        places.update(at for at in more if lo <= at < end)
        here, lo = lo, None
        for at in sorted(places):
            got = look(at, end)
            if not got:
                continue
            size, hidden = out[at] = got
            # The size of an encrypted volume is not in its first record.
            lo = at + (size or sector)
            # A volume of an earlier layout can start before that of the last
            # one and reach over it.
            for n in (63 * sector, 2048 * sector):
                if here <= at < n < at + size:
                    also = look(n, end)
                    if also:
                        out[n] = also
                        lo = max(lo, n + (also[0] or sector))
            break
    rows = []
    places = sorted(out)
    for n, at in enumerate(places):
        size, hidden = out[at]
        after = places[n + 1] if n + 1 < len(places) else end
        rows.append((at, after - at if hidden else size, hidden))
    return rows, over
