"""The partition table of BSD systems, the disklabel, which is kept inside one
partition of the disk's MBR (a "slice"), or at the start of a disk that has no
other table. Read from FreeBSD's sys/disk/bsd.h and OpenBSD's
sys/disklabel.h."""

import struct

MAGIC = 0x82564557
SWAP = 1
TYPES = {1: "BSD swap", 7: "BSD UFS", 8: "MS-DOS", 14: "Vinum",
         12: "ISO 9660", 15: "BSD RAID", 17: "Linux ext2", 18: "NTFS",
         27: "FreeBSD ZFS"}
SLICES = {0xA5: "FreeBSD", 0xA6: "OpenBSD", 0xA9: "NetBSD"}
OPENBSD = "0xA6"
MOST = 64
PLACES = (512, 0, 64, 128)


def read(source, start, sector):
    """(bytes in a sector, [(letter, type number, first sector, sectors)],
    first sector of partition c) as the label in the slice at byte `start`
    gives them, or None if there is no label."""
    for at in PLACES if sector == 512 else (sector,) + PLACES:
        head = source.read_at(start + at, 148 + 16 * MOST)
        for order in "<>":
            got = _parse(head, order)
            if got:
                return got
    return None


def _parse(raw, order):
    if len(raw) < 148 or struct.unpack_from(order + "I", raw)[0] != MAGIC \
            or struct.unpack_from(order + "I", raw, 132)[0] != MAGIC:
        return None
    count, = struct.unpack_from(order + "H", raw, 138)
    if not 0 < count <= MOST or len(raw) < 148 + 16 * count:
        return None
    total = 0
    for word in struct.unpack_from(order + "%dH" % (74 + 8 * count), raw):
        total ^= word
    unit, = struct.unpack_from(order + "I", raw, 40)
    if total or unit not in (512, 1024, 2048, 4096):
        return None
    # OpenBSD has the upper half of places and sizes where others have the
    # size of a fragment.
    wide = struct.unpack_from(order + "H", raw, 114)[0] == 1
    rows, whole = [], None
    for n in range(count):
        size, first, high_first, high_size, kind = struct.unpack_from(
            order + "IIHHB", raw, 148 + 16 * n)
        if wide:
            first |= high_first << 32
            size |= high_size << 32
        if n == 2:
            whole = first
        if kind and size:
            letter = chr(97 + n) if n < 26 else chr(65 + n - 26) \
                if n < 52 else str(n)
            rows.append((letter, kind, first, size))
    return unit, rows, whole


def partitions(source, parts, sector):
    """`parts` with each slice that has a label of its own replaced by the
    partitions in it, and what to say of that."""
    out, said = [], []
    for p in parts:
        number = int(p["type_id"], 16) if p["scheme"] == "MBR" else None
        got = read(source, p["offset"], sector) if number in SLICES else None
        rows = _rows(source, got, p["offset"], p["type_id"] == OPENBSD,
                     sector) if got else []
        if not rows:
            out.append(p)
            continue
        said.append(
            "%s (%s) has a partition table of its own, a BSD disklabel. The "
            "partitions in it are listed in its place." % (
                p["slot"], p["type"]))
        out += [dict(r, slot="%s, %s" % (p["slot"], r["slot"]),
                     index=p["index"]) for r in rows]
    return out, said


def whole(source, sector):
    """The partitions of a disk that has a label and no other table."""
    got = read(source, 0, sector)
    return _rows(source, got, 0, False, sector) if got else []


def _rows(source, got, start, absolute, sector):
    unit, rows, first = got
    # Places count from the start of the disk or of the slice. Partition c is
    # the whole of the slice, or of the disk on OpenBSD.
    base = 0 if absolute or first and first * unit == start else start
    out = []
    for letter, kind, at, size in rows:
        offset, length = base + at * unit, size * unit
        if offset >= source.size or offset < start and not absolute:
            continue
        if letter == "c" and (kind == 0 or at == first and any(
                r[0] != "c" and r[2] >= at and r[2] + r[3] <= at + size
                for r in rows)):
            continue
        out.append({
            "scheme": "BSD", "slot": letter,
            "type_id": "%d" % kind,
            "type": TYPES.get(kind, "BSD type %d" % kind),
            "start_sector": offset // sector, "sector_count": length // sector,
            "offset": offset, "size": length})
    return out
