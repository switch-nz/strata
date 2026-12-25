"""Windows dynamic disks: the database of the Logical Disk Manager (LDM).

A dynamic disk has a database of its own, 1 MB long, that lists every disk of
its group and every volume over them, whatever the partition table says. Each
disk of the group carries the same database, so one disk is enough to know
what the volumes were and which disks are missing.

    PRIVHEAD   says where the database and the space for volumes are
    TOCBLOCK   says where in the database the records start
    VMDB       heads the records and counts them
    VBLK       the records: volumes, their components (the copies of a
               mirror, or the stripes), the partitions those are made of, and
               the disks they are on

Numbers in it are big-endian. Sizes are in sectors."""

import bisect
import struct
import uuid

from .lvm import Refused

SECTOR = 512
META_TYPE = "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3"
DATA_TYPE = "af9b60a0-1431-4f62-bc68-3311714a69ad"
MBR_TYPE = 0x42

MAX_DATABASE = 16 << 20
MAX_COLUMNS = 32                        # what Windows allows
STRIPED, SPANNED, RAID5 = 1, 2, 3
VOLUME, COMPONENT, PARTITION, DISK3, GROUP = 1, 2, 3, 4, 5


class LdmError(ValueError):
    pass


def _text(raw):
    return raw.split(b"\0")[0].decode("latin-1").strip()


class _Fields(object):
    """The fields of a record, one after another. Many are written as a
    length and that many bytes."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        got = self.data[self.at:self.at + n]
        if len(got) < n:
            raise LdmError("a record in its database is cut short")
        self.at += n
        return got

    def var(self):
        return self.take(self.take(1)[0])

    def number(self):
        got = self.var()
        if len(got) > 8:
            raise LdmError("a number in its database is too long")
        return int.from_bytes(got, "big")

    def name(self):
        return self.var().decode("latin-1")

    def big(self):
        return struct.unpack(">Q", self.take(8))[0]


class Record(object):
    """One object of the database, with what its kind has."""

    def __init__(self, **fields):
        self.__dict__.update(fields)


def _volume(f, flags):
    r = Record(kind=VOLUME, id=f.number(), name=f.name(), label=f.name())
    f.var()
    f.take(14 + 1 + 1 + 1 + 3 + 1)          # state, type, number, flags
    r.components = f.number()
    f.take(16)
    r.size = f.number()
    f.take(4)
    r.fs_type = f.take(1)[0]
    r.guid = str(uuid.UUID(bytes=f.take(16)))
    for bit in (0x08, 0x20, 0x80):
        if flags & bit:
            f.var()
    r.hint = f.name() if flags & 0x02 else ""
    return r


def _component(f, flags):
    r = Record(kind=COMPONENT, id=f.number(), name=f.name(), state=f.name(),
               layout=f.take(1)[0])
    f.take(4)
    r.count = f.number()
    f.take(16)
    r.parent = f.number()
    f.take(1)
    r.chunk = r.columns = 0
    if flags & 0x10:
        r.chunk, r.columns = f.number(), f.number()
    return r


def _partition(f, flags):
    r = Record(kind=PARTITION, id=f.number(), name=f.name())
    f.take(12)
    r.start, r.within = f.big(), f.big()
    r.size, r.parent, r.disk = f.number(), f.number(), f.number()
    r.column = f.number() if flags & 0x08 else 0
    return r


def _disk(f, revision):
    r = Record(kind=DISK3, id=f.number(), name=f.name())
    if revision == 3:
        r.guid = f.name().lower()
    else:
        r.guid = str(uuid.UUID(bytes=f.take(16)))
    return r


# The revisions of each kind of record whose fields are known.
KNOWN = {VOLUME: (5,), COMPONENT: (3,), PARTITION: (3,), DISK3: (3, 4)}


class Database(object):
    """What one disk says of the whole group."""

    def __init__(self, data):
        self.findings = []
        toc = None
        for at in (1, 2, len(data) // SECTOR - 3, len(data) // SECTOR - 2):
            d = data[at * SECTOR:(at + 1) * SECTOR]
            if d[:8] == b"TOCBLOCK" and len(d) == SECTOR:
                seq = struct.unpack_from(">I", d, 8)[0]
                if toc is None or seq > toc[0]:
                    toc = (seq, d)
        if toc is None:
            raise LdmError("its database has no table of contents")
        for at in (36, 70):
            if _text(toc[1][at:at + 8]) == "config":
                start = struct.unpack_from(">Q", toc[1], at + 10)[0] * SECTOR
                break
        else:
            raise LdmError("its database does not say where its records are")
        head = data[start:start + SECTOR]
        if head[:4] != b"VMDB" or len(head) < SECTOR:
            raise LdmError("the head of its database is missing")
        last, size, first, status = struct.unpack_from(">IIIH", head, 4)
        self.name = _text(head[22:53])
        self.group = _text(head[53:117]).lower()
        self.sequence, self.pending = struct.unpack_from(">QQ", head, 117)
        counts = struct.unpack_from(">IIII", head, 133)
        if not 32 <= size <= 4096 or first < SECTOR:
            raise LdmError("the head of its database is damaged")
        if status != 1 or self.pending != self.sequence:
            self.findings.append(
                "The database of the dynamic disks was being changed when "
                "this disk was last used. What was settled is read.")
        self.records = {VOLUME: {}, COMPONENT: {}, PARTITION: {}, DISK3: {}}
        self._read(data[start + first:], size, last)
        for kind, count, what in zip(
                (VOLUME, COMPONENT, PARTITION, DISK3), counts,
                ("volumes", "components", "partitions", "disks")):
            if len(self.records[kind]) != count:
                self.findings.append(
                    "The database of the dynamic disks says it has %d %s, "
                    "and %d can be read." % (
                        count, what, len(self.records[kind])))

    def _read(self, data, size, last):
        spread = {}
        for at in range(0, min(len(data) - size + 1, size * last), size):
            d = data[at:at + size]
            if d[:4] != b"VBLK":
                break
            record, entry, entries = struct.unpack_from(">IHH", d, 8)
            if entries > 1:
                if entry < entries:
                    spread.setdefault((record, entries), {})[entry] = d[16:]
            else:
                self._add(d[16:])
        for (_, entries), parts in sorted(spread.items()):
            if len(parts) == entries:
                self._add(b"".join(parts[i] for i in range(entries)))
            else:
                self.findings.append("A record of the dynamic disks' "
                                     "database lacks a part.")

    def _add(self, d):
        status, flags, kind = struct.unpack_from(">HBB", d)
        revision, kind = kind >> 4, kind & 15
        if kind in (0, GROUP):
            return
        if status == 2:
            return                      # being added when the disk stopped
        if revision not in KNOWN.get(kind, ()):
            self.findings.append(
                "The dynamic disks' database has a record of a kind Strata "
                "does not know (type %d, revision %d)." % (kind, revision))
            return
        f = _Fields(d[8:])
        try:
            r = _disk(f, revision) if kind == DISK3 else {
                VOLUME: _volume, COMPONENT: _component,
                PARTITION: _partition}[kind](f, flags)
        except (LdmError, ValueError):
            self.findings.append("A record of the dynamic disks' database is "
                                 "damaged and was not read.")
            return
        self.records[kind][r.id] = r


class Disk(object):
    """A dynamic disk at `base` in `source`: where its space is, and what its
    database says. `heads` are the places its PRIVHEAD can be."""

    def __init__(self, source, base, size, heads):
        self.base, self.size = base, size
        h = None
        for at in heads:
            h = source.read_at(base + at, SECTOR)
            if h[:8] == b"PRIVHEAD" and len(h) == SECTOR:
                break
        else:
            raise LdmError("its private header is missing")
        self.guid = _text(h[48:112]).lower()
        self.group = _text(h[176:240]).lower()
        self.name = _text(h[240:272])
        start, length, config, held = struct.unpack_from(">QQQQ", h, 0x11B)
        self.start, self.length = base + start * SECTOR, length * SECTOR
        self.config, self.held = base + config * SECTOR, held * SECTOR
        self.findings, self.database, self.why = [], None, None
        if self.held > MAX_DATABASE or self.held < 8 * SECTOR:
            self.why = "its private header gives its database a wrong size"
            return
        data = source.read_at(self.config, self.held) \
            if self.config + self.held <= base + size else b""
        if len(data) < self.held:
            self.why = "its database is outside the image"
            return
        try:
            self.database = Database(data)
        except (LdmError, struct.error) as exc:
            self.why = str(exc)
            return
        self.findings += self.database.findings

    @property
    def sequence(self):
        return self.database.sequence if self.database else -1


def disk(source, base, size, metadata=None):
    """The Disk at `base`. `metadata` is the (offset, size) of the partition a
    GPT disk keeps its database in."""
    if metadata is None:
        heads = [6 * SECTOR, size - SECTOR]
    else:
        at, held = metadata[0] - base, metadata[1]
        heads = [at + held - SECTOR, at + 1856 * SECTOR]
    return Disk(source, base, size, [h for h in heads if h >= 0])


class Group(object):
    """The disks of one group that are here, read by the newest description
    any of them has."""

    def __init__(self, disks):
        self.disks = disks
        best = max(disks, key=lambda d: d.sequence)
        self.database = best.database
        self.name = self.database.name or best.name
        records = self.database.records
        self.volumes = sorted(records[VOLUME].values(), key=lambda v: v.id)
        self.known = records[DISK3]
        self.here, self.findings = {}, []
        for d in disks:
            for r in self.known.values():
                if r.guid != d.guid:
                    continue
                if r.id in self.here:
                    old = self.here[r.id]
                    self.findings.append(
                        "Two of the disks are copies of the dynamic disk %s. "
                        "The one with the newer description is used, or the "
                        "first if they have the same." % r.name)
                    if old.sequence >= d.sequence:
                        continue
                self.here[r.id] = d
        self.missing = [r for i, r in sorted(self.known.items())
                        if i not in self.here]

    def disk_name(self, d):
        return next((self.known[i].name for i, x in self.here.items()
                     if x is d), None)

    def parts(self, component):
        return sorted((p for p in self.database.records[PARTITION].values()
                       if p.parent == component.id),
                      key=lambda p: (p.column, p.within))

    def components(self, vol):
        return sorted((c for c in self.database.records[COMPONENT].values()
                       if c.parent == vol.id), key=lambda c: c.id)

    def extent(self, part):
        """(where a partition is in the image, its size), or None if its disk
        is not here."""
        d = self.here.get(part.disk)
        if d is None:
            return None
        size = part.size * SECTOR
        if not size or part.start * SECTOR + size > d.length:
            raise Refused("its description does not add up")
        return d.start + part.start * SECTOR, size

    def describe(self, vol):
        comps = self.components(vol)
        if len(comps) > 1:
            return "Mirrored volume"
        layout = comps[0].layout if comps else None
        if layout == SPANNED:
            return "Spanned volume" if len({
                p.disk for p in self.parts(comps[0])}) > 1 else \
                "Simple volume"
        return {STRIPED: "Striped volume", RAID5: "RAID 5 volume"}.get(
            layout, "Volume")

    def lacks(self, component):
        """The names of the disks a component needs that are not here."""
        return [self.known[i].name if i in self.known else "unknown"
                for i in sorted({p.disk for p in self.parts(component)})
                if i not in self.here]

    def reader(self, source, vol):
        """What reads a volume, or Refused."""
        comps = self.components(vol)
        if not comps or len(comps) != vol.components:
            raise Refused("its description does not add up")

        def age(c):
            """How old the oldest description among its disks is."""
            return min(self.here[p.disk].sequence for p in self.parts(c)
                       if p.disk in self.here)

        why, able = None, []
        for c in comps:
            try:
                able.append((c, self._reader(source, vol, c)))
            except Refused as exc:
                why = why or exc
        if not able:
            raise why
        # A copy whose disk was left behind can be older than the other.
        used, reader = max(able, key=lambda x: age(x[0]))
        reader.copies, reader.used = len(comps), used
        reader.stale = [c for c, _ in able if age(c) < age(used)]
        return reader

    def _reader(self, source, vol, comp):
        parts = self.parts(comp)
        size = vol.size * SECTOR
        if not parts or len(parts) != comp.count or not size:
            raise Refused("its description does not add up")
        gone = self.lacks(comp)
        if comp.layout == SPANNED:
            if gone:
                raise Refused(_not_here(gone, parts))
            pieces, at = [], 0
            for p in parts:
                if p.within * SECTOR != at:
                    raise Refused("its description does not add up")
                where, n = self.extent(p)
                pieces.append((at, where, n))
                at += n
            if at < size:
                raise Refused("its description does not add up")
            return Spanned(source, pieces, size, vol.name)
        if comp.layout not in (STRIPED, RAID5):
            raise Refused("volumes of its kind are not read")
        n, chunk = comp.columns, comp.chunk * SECTOR
        if not (2 <= n <= MAX_COLUMNS and chunk) or len(parts) != n or \
                [p.column for p in parts] != list(range(n)):
            raise Refused("its description does not add up")
        spare = comp.layout == RAID5
        if len(gone) > spare:
            raise Refused(_not_here(gone, parts))
        columns = [self.extent(p) for p in parts]
        rows = min(c[1] for c in columns if c) // chunk
        if rows * chunk * (n - spare) < size or spare and n < 3:
            raise Refused("its description does not add up")
        reader = Striped(source, [c and c[0] for c in columns], chunk, spare,
                         size, vol.name)
        reader.rebuilt = gone
        return reader


def _not_here(names, parts):
    some = len(names) < len({p.disk for p in parts})
    return "it is %son %s, which %s not here" % (
        "also " if some else "", " and ".join(names),
        "is" if len(names) == 1 else "are")


class _Volume(object):
    """What both kinds of reader share. `place` says where a byte is in the
    image (None if it is not there) and how many bytes follow it there."""

    copies, used, stale, rebuilt = 1, None, (), ()

    def __init__(self, source, size, label):
        self.source, self.size, self.label = source, size, label
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = []
        while length:
            at, n = self.place(offset)
            n = min(n, length)
            got = self.source.read_at(at, n) if at is not None else \
                self._missing(offset, n)
            out.append(got)
            if len(got) < n:
                break                   # a cut image: never close up the hole
            offset += n
            length -= n
        return b"".join(out)

    def position(self, offset):
        got = self.place(offset)
        return got and got[0]


class Spanned(_Volume):
    """One partition after another, `pieces` [(in volume, in image, size)]."""

    def __init__(self, source, pieces, size, label=""):
        super().__init__(source, size, label)
        self.pieces = pieces
        self.starts = [p[0] for p in pieces]

    def place(self, offset):
        if not 0 <= offset < self.size:
            return None
        a, b, n = self.pieces[bisect.bisect_right(self.starts, offset) - 1]
        return b + offset - a, min(a + n, self.size) - offset


class Striped(_Volume):
    """Chunks over several columns in turn. With parity, each row has one
    chunk of it, on the last column in the first row and one column earlier
    in each row after, and the data of a row starts on the column after it
    (what Linux calls left-symmetric)."""

    def __init__(self, source, columns, chunk, parity, size, label=""):
        super().__init__(source, size, label)
        self.columns, self.chunk, self.parity = columns, chunk, bool(parity)

    def _find(self, offset):
        n = len(self.columns)
        number, inside = divmod(offset, self.chunk)
        row, k = divmod(number, n - self.parity)
        if self.parity:
            k = (n - 1 - row % n + 1 + k) % n
        return k, row * self.chunk + inside, \
            min(self.chunk - inside, self.size - offset)

    def place(self, offset):
        if not 0 <= offset < self.size:
            return None
        k, at, left = self._find(offset)
        base = self.columns[k]
        return None if base is None else base + at, left

    def _missing(self, offset, length):
        """What a missing disk held, from what the others hold."""
        k, at, _ = self._find(offset)
        total = 0
        for i, base in enumerate(self.columns):
            if i == k:
                continue
            got = self.source.read_at(base + at, length)
            if len(got) < length:
                return b""
            total ^= int.from_bytes(got, "little")
        return total.to_bytes(length, "little")


def groups(disks):
    """([Group], [Disk that belongs to none, for want of a database])."""
    held = {}
    alone = [d for d in disks if d.database is None]
    for d in disks:
        if d.database is not None:
            held.setdefault(d.group, []).append(d)
    # A disk whose own copy cannot be read is spoken for by the others.
    for d in list(alone):
        if d.group in held:
            held[d.group].append(d)
            alone.remove(d)
    return [Group(ds) for ds in held.values()], alone


def is_dynamic(part):
    """"data" or "metadata" for the partitions that mark a dynamic disk."""
    kind = part.get("type_id")
    if isinstance(kind, str):
        kind = kind.lower()
    if part.get("scheme") == "GPT":
        return {META_TYPE: "metadata", DATA_TYPE: "data"}.get(kind)
    return "data" if part.get("scheme") == "MBR" and \
        str(kind) in ("0x42", "66") else None


def on(source, parts, base=0, size=None):
    """(Disk or None, why there is none) for the disk at `base`, whose
    partitions are `parts`; (None, None) if it is not a dynamic one."""
    kinds = [(is_dynamic(p), p) for p in parts]
    if not any(k for k, _ in kinds):
        return None, None
    held = [(p["offset"], p["size"]) for k, p in kinds if k == "metadata"]
    if not held and any(p.get("scheme") == "GPT" for _, p in kinds):
        return None, "the partition its database is kept in is missing"
    try:
        return disk(source, base, source.size if size is None else size,
                    held[0] if held else None), None
    except (LdmError, struct.error) as exc:
        return None, str(exc)


def across(paths, opener):
    """The groups that have more than one disk among the images at `paths`,
    as mdraid.sets returns them, and the names of the images that are dynamic
    disks."""
    from . import volume
    found, names, dynamic = [], {}, set()
    for path in paths:
        short = path.replace("\\", "/").rsplit("/", 1)[-1]
        img = opener(path)
        try:
            d, why = on(img, volume.partitions(img))
        finally:
            getattr(img, "close", lambda: None)()
        if d is None and why is None:
            continue
        dynamic.add(short)
        if d is not None:
            found.append(d)
            names[id(d)] = (path, short)
    out = []
    for g in groups(found)[0]:
        used = [d for d in g.disks if d in g.here.values()]
        if len(used) < 2 and not g.missing:
            continue
        notes = list(g.findings)
        if g.missing:
            notes.append(
                "%d of the group's %d disks %s not among these images "
                "(Windows knew %s as %s). Volumes that need %s cannot be "
                "read." % (
                    len(g.missing), len(g.known),
                    "is" if len(g.missing) == 1 else "are",
                    "it" if len(g.missing) == 1 else "them",
                    ", ".join(r.name for r in g.missing),
                    "it" if len(g.missing) == 1 else "them"))
        out.append({
            "title": "Windows dynamic disks %s, %d disks" % (
                g.name, len(g.known)),
            "definition": {
                "name": (g.name or "Dynamic disks")[:80], "level": "ldm",
                "members": [{"path": names[id(d)][0]} for d in used]}
            if len(used) > 1 else None,
            "notes": notes, "members": []})
    return out, dynamic
