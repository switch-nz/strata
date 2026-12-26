"""The "super" partition of Android 10 and later, which holds the system
partitions (system, vendor, product) as logical partitions of its own.

Its records are in AOSP's liblp, metadata_format.h. After 4096 bytes that are
kept free comes the geometry, twice, and then the metadata: one description of
the partitions for each slot the device can start from, and a second copy of
each. Everything has a SHA-256.
"""
import hashlib
import struct

RESERVED = GEOMETRY_SIZE = 4096
GEOMETRY_MAGIC = 0x616C4467
HEADER_MAGIC = 0x414C5030
MAJOR, MINOR_MOST = 10, 2
SECTOR = 512
SUFFIXED = 2                            # of a partition's attributes
UPDATED = 4
DISABLED = 8
DEVICE_SUFFIXED = 1
LINEAR, ZERO = 0, 1
MOST_METADATA = 16 << 20
MOST_SLOTS = 26
TABLES = (("partitions", 52), ("extents", 24), ("groups", 48),
          ("devices", 64))


def _name(raw):
    return raw.split(b"\0")[0].decode("ascii", "backslashreplace")


def _is(raw, digest):
    return hashlib.sha256(raw).digest() == digest


def _whole(raw, at):
    """Whether `raw`, with its checksum of 32 bytes at `at`, is sound."""
    return _is(raw[:at] + bytes(32) + raw[at + 32:], raw[at:at + 32])


def geometry(source, base):
    """(bytes for each metadata, how many slots) of a super partition at
    `base`, or None if none is there."""
    for copy in (0, 1):
        raw = source.read_at(base + RESERVED + copy * GEOMETRY_SIZE, 52)
        if len(raw) < 52:
            continue
        magic, size = struct.unpack_from("<II", raw)
        if (magic, size) != (GEOMETRY_MAGIC, 52) or not _whole(raw, 8):
            continue
        most, slots = struct.unpack_from("<II", raw, 40)
        if 0 < slots <= MOST_SLOTS and 256 <= most <= MOST_METADATA \
                and not most % SECTOR:
            return most, slots
    return None


class Partition(object):

    def __init__(self, name, attributes, extents):
        self.name, self.attributes = name, attributes
        self.extents = extents          # [(sectors, device or None, sector)]
        self.size = sum(e[0] for e in extents) * SECTOR


class Slot(object):
    """What the metadata of one slot says."""

    def __init__(self, number, raw):
        self.number = number
        magic, major, minor, size = struct.unpack_from("<IHHI", raw)
        if magic != HEADER_MAGIC:
            raise ValueError("it does not start with Android's mark")
        if major != MAJOR or minor > MINOR_MOST:
            raise ValueError("it is of a version Strata does not know (%d.%d)"
                             % (major, minor))
        if size != (256 if minor >= 2 else 128) or \
                not _whole(raw[:size], 12):
            raise ValueError("its header is damaged")
        length, = struct.unpack_from("<I", raw, 44)
        body = raw[size:size + length]
        if len(body) < length or not _is(body, raw[48:80]):
            raise ValueError("its tables are damaged")
        tables = {}
        for i, (what, least) in enumerate(TABLES):
            at, count, width = struct.unpack_from("<III", raw, 80 + 12 * i)
            if width < least or at + count * width > length:
                raise ValueError("its tables make no sense")
            tables[what] = [body[at + n * width:at + (n + 1) * width]
                            for n in range(count)]
        suffix = "_" + chr(ord("a") + number)
        self.devices = []
        for row in tables["devices"]:
            first, _align, _off, size = struct.unpack_from("<QIIQ", row)
            flags, = struct.unpack_from("<I", row, 60)
            self.devices.append((
                _name(row[24:60]) + (suffix if flags & DEVICE_SUFFIXED
                                     else ""), first, size))
        self.partitions = []
        for row in tables["partitions"]:
            flags, first, count = struct.unpack_from("<III", row, 36)
            if first + count > len(tables["extents"]):
                raise ValueError("its tables make no sense")
            extents = []
            for e in tables["extents"][first:first + count]:
                sectors, kind, at, device = struct.unpack_from("<QIQI", e)
                if kind == LINEAR and device >= len(self.devices) or \
                        kind not in (LINEAR, ZERO):
                    raise ValueError("its tables make no sense")
                extents.append((sectors, device, at) if kind == LINEAR
                               else (sectors, None, 0))
            self.partitions.append(Partition(
                _name(row[:36]) + (suffix if flags & SUFFIXED else ""),
                flags, extents))


class Super(object):

    def __init__(self, source, base, most, slots):
        self.slots, self.findings = [], []
        self.count = slots
        first = base + RESERVED + 2 * GEOMETRY_SIZE
        self.records = first - base + 2 * most * slots
        for n in range(slots):
            why = None
            for copy in (0, 1):
                raw = source.read_at(first + (copy * slots + n) * most, most)
                try:
                    self.slots.append(Slot(n, raw))
                except (ValueError, struct.error) as exc:
                    # A slot that was never written is all zeros.
                    if raw.count(0) < len(raw):
                        why = why or str(exc)
                    continue
                if why:
                    self.findings.append(
                        "The first description of its partitions for slot %s "
                        "cannot be used: %s. The second copy is read." % (
                            letter(n), why))
                    why = None
                break
            if why:
                self.findings.append(
                    "The description of its partitions for slot %s cannot be "
                    "used: %s." % (letter(n), why))


def letter(number):
    return chr(ord("A") + number)


def read(source, base):
    """The Super at `base`, or None if there is none."""
    got = geometry(source, base)
    return Super(source, base, *got) if got else None
