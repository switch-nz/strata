"""Linux LVM2: the logical volumes on a disk's physical volumes.

A physical volume starts with a label in one of its first four sectors, which
says where its metadata areas are. Each area is a ring of text: every change
writes the whole description of the volume group again, and the area's header
points at the current one. The description gives each logical volume as
segments, each a run of extents on a physical volume or on another logical
volume that is not shown.

Read here: linear, striped, mirrored and RAID volumes (engine/lvmraid.py), and,
with the records the kernel keeps for them, snapshots and thin volumes
(engine/lvmcow.py) and volumes with a cache in front (engine/lvmcache.py). The
rest are named, with the reason they are not read. Nothing is guessed: a volume
with one extent on a disk that is not here is not opened at all, unless the
others hold a copy or parity of it, since a filesystem with a hole in it reads
as one with damage.

Offsets are bytes. A volume's bytes are described by pieces,
(start in the volume, position in the image, length), in order and without
gaps. The position is None for bytes of a thin volume that were never written:
they are stored nowhere and read as zeros. For bytes laid out by a rule, as
stripes are, it is a Spot: a place in a body that knows the rule."""

import bisect
import re
import struct
import zlib

SECTOR = 512
LABEL = b"LABELONE"
LABEL_TYPE = b"LVM2 001"
AREA_MAGIC = b" LVM2 x[5A%r0N*>"
CRC_START = 0xF597A6CF

MAX_TEXT = 32 << 20
MAX_AREAS = 16
MAX_DEPTH = 32
MAX_PIECES = 1 << 20

# Segment types whose bytes are not laid out plainly, and what to say.
NOT_READ = {
    "thin-pool": "it is the store of a thin pool, not a volume",
    "cache-pool": "it is a cache, not a volume",
    "vdo": "its data is deduplicated and compressed (VDO)",
    "vdo-pool": "it is the store of a VDO pool, not a volume",
    "error": "LVM marks a part of it as lost",
    "integrity": "it is kept with checksums of its own (dm-integrity)",
}


class LvmError(ValueError):
    pass


def _crc(data):
    return zlib.crc32(data, CRC_START ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def label_at(source, offset=0):
    """Where the label sector of a physical volume at `offset` is, or None."""
    head = source.read_at(offset, 4 * SECTOR)
    for n in range(len(head) // SECTOR):
        s = head[n * SECTOR:(n + 1) * SECTOR]
        if s[:8] == LABEL and s[24:32] == LABEL_TYPE \
                and struct.unpack_from("<Q", s, 8)[0] == n:
            return offset + n * SECTOR
    return None


# -- the text -----------------------------------------------------------------

_TOKEN = re.compile(
    r'\s+|#[^\n]*|(?P<str>"(?:[^"\\]|\\.)*")|(?P<punct>[{}=\[\],])'
    r'|(?P<num>[-+]?\d+(?:\.\d+)?(?![\w.+-]))|(?P<name>[^\s{}=\[\],"#]+)', re.S)


def parse_text(text):
    """LVM's configuration text as nested dicts, lists, numbers and strings."""
    out = root = {}
    stack, pos, name, value_for, array = [], 0, None, None, None

    def put(value):
        nonlocal value_for
        if array is not None:
            array.append(value)
        elif value_for is not None:
            out[value_for] = value
            value_for = None
        else:
            raise LvmError("a value stands on its own")

    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            raise LvmError("the text cannot be read at character %d" % pos)
        pos = m.end()
        kind = m.lastgroup
        if kind is None:
            continue
        got = m.group(kind)
        if kind == "str":
            put(re.sub(r"\\(.)", r"\1", got[1:-1], flags=re.S))
        elif kind == "num" and (array is not None or value_for is not None):
            put(float(got) if "." in got else int(got))
        elif kind in ("name", "num"):
            if name is not None or value_for is not None or array is not None:
                raise LvmError("a name is out of place")
            name = got
        elif got == "{":
            if name is None or len(stack) >= MAX_DEPTH:
                raise LvmError("a section has no name")
            stack.append(out)
            out[name] = inner = {}
            out, name = inner, None
        elif got == "}":
            if not stack or name is not None or value_for is not None:
                raise LvmError("a section ends early")
            out = stack.pop()
        elif got == "=":
            if name is None:
                raise LvmError("a value has no name")
            value_for, name = name, None
        elif got == "[":
            if value_for is None or array is not None:
                raise LvmError("a list is out of place")
            array = []
        elif got == "]":
            if array is None:
                raise LvmError("a list ends early")
            done, array = array, None
            put(done)
        elif array is None:                                     # a comma
            raise LvmError("a comma is out of place")
    if stack or array is not None or name is not None:
        raise LvmError("the text ends early")
    return root


# -- a physical volume --------------------------------------------------------

def _locations(sector, at):
    out = []
    while at + 16 <= SECTOR and len(out) < MAX_AREAS:
        off, size = struct.unpack_from("<2Q", sector, at)
        at += 16
        if not off:
            break
        out.append((off, size))
    return out, at


class Physical:
    """One physical volume: its id, and the volume group its metadata
    describes (None, with the reason in `problem`, where it has none)."""

    def __init__(self, source, offset, size):
        self.source = source
        self.offset = offset
        self.size = size
        self.group = None
        self.name = None
        self.problem = None
        self.findings = []
        at = label_at(source, offset)
        if at is None:
            raise LvmError("There is no LVM2 label here.")
        s = source.read_at(at, SECTOR)
        crc, start = struct.unpack_from("<2I", s, 16)
        if len(s) < SECTOR or not 32 <= start <= SECTOR - 40:
            raise LvmError("The LVM2 label is damaged.")
        if _crc(s[20:]) != crc:
            self.findings.append("The LVM2 label's checksum does not match.")
        self.uuid = s[start:start + 32].decode("ascii", "replace")
        self.data_areas, at = _locations(s, start + 40)
        self.areas, at = _locations(s, at)
        best = None
        for area, length in self.areas:
            try:
                seqno, name, group = self._area(area, length)
            except LvmError as exc:
                self.problem = self.problem or str(exc)
                continue
            if best is None or seqno > best[0]:
                best = (seqno, name, group)
        if best is not None:
            self.name, self.group, self.problem = best[1], best[2], None
        elif not self.areas:
            self.problem = "It holds no metadata of its own."

    @property
    def seqno(self):
        """How new its description of the group is; -1 if it has none."""
        return -1 if self.group is None else self.group.get("seqno", 0)

    def _area(self, area, length):
        head = self.source.read_at(self.offset + area, SECTOR)
        if len(head) < SECTOR or head[4:20] != AREA_MAGIC:
            raise LvmError("Its metadata area is damaged.")
        if _crc(head[4:]) != struct.unpack_from("<I", head)[0]:
            self.findings.append(
                "The checksum of an LVM2 metadata area's header does not "
                "match.")
        _, start, room = struct.unpack_from("<I2Q", head, 20)
        off, size, crc, flags = struct.unpack_from("<2Q2I", head, 40)
        if not off or not size:
            raise LvmError("It belongs to no volume group.")
        if start != area or not SECTOR <= off < room or \
                size > min(room - SECTOR, MAX_TEXT):
            raise LvmError("Its metadata area is damaged.")
        first = min(size, room - off)
        text = self.source.read_at(self.offset + area + off, first)
        # The ring wraps to just after the area's header.
        if first < size:
            text += self.source.read_at(self.offset + area + SECTOR,
                                        size - first)
        if len(text) < size or _crc(text) != crc:
            raise LvmError("Its volume group's description does not match "
                           "its checksum.")
        got = parse_text(text.rstrip(b"\0").decode("utf-8", "replace"))
        for name, value in got.items():
            if isinstance(value, dict) and "extent_size" in value:
                return _number(value, "seqno"), name, value
        raise LvmError("Its metadata describes no volume group.")


def _why_alone(p, physicals, taken):
    if p.problem:
        return p.problem
    for q in physicals:
        if q.offset in taken and _bare(q.uuid) == _bare(p.uuid):
            return ("It is another copy of the one at 0x%X, as the disks of "
                    "a mirror are; that one is read." % q.offset)
    return "Its volume group does not list it."


def _number(d, key):
    v = d.get(key)
    if not isinstance(v, int) or v < 0:
        raise LvmError("The volume group's description has no usable %s."
                       % key)
    return v


def _section(d, key):
    v = d.get(key)
    return v if isinstance(v, dict) else {}


def _bare(uuid):
    return str(uuid).replace("-", "")


# -- a volume group -----------------------------------------------------------

class Refused(Exception):
    """Why a logical volume is not read."""


class Body:
    """Bytes that are laid out by a rule. `place` says where a byte is in the
    image, None if it is not there, and how many bytes follow it there;
    `missing` reads what is not there; `spans` lists [(from, to)] in the image
    of all it is kept in."""

    size = 0

    def __init__(self, source):
        self.source = source

    def missing(self, offset, length):
        return bytes(length)

    def read_at(self, offset, length):
        out = []
        length = min(length, self.size - offset)
        while length > 0:
            at, n = self.place(offset)
            n = min(n, length)
            got = self.missing(offset, n) if at is None else \
                self.source.read_at(at, n)
            out.append(got)
            if len(got) < n:
                break                   # a cut image: never close up the hole
            offset += n
            length -= n
        return b"".join(out)


class Spot:
    """A place in a body, for use as the position of a piece."""

    __slots__ = ("body", "at")

    def __init__(self, body, at=0):
        self.body, self.at = body, at

    def __add__(self, n):
        return Spot(self.body, self.at + n)

    def __eq__(self, other):
        return isinstance(other, Spot) and self.body is other.body and \
            self.at == other.at

    __hash__ = None


def spans(pieces):
    """[(from, to)] in the image of all that `pieces` are kept in."""
    out, seen = [], []
    for _, b, n in pieces:
        if not isinstance(b, Spot):
            if b is not None:
                out.append((b, b + n))
        elif not any(b.body is s for s in seen):
            seen.append(b.body)
            out.extend(b.body.spans())
    return out


class Group:
    """A volume group, over those of its physical volumes that are here."""

    def __init__(self, name, desc, physicals, source):
        self.name = name
        self.source = source
        self.pools = {}
        self.notes = {}                 # what to say of how a volume was read
        self.reading = []
        self.extent = _number(desc, "extent_size") * SECTOR
        if not self.extent:
            raise LvmError("The volume group's extents have no size.")
        self.volumes = {k: v for k, v in
                        _section(desc, "logical_volumes").items()
                        if isinstance(v, dict)}
        here = {}
        for p in physicals:             # the newest of several copies
            old = here.get(_bare(p.uuid))
            if old is None or p.seqno > old.seqno:
                here[_bare(p.uuid)] = p
        self.places, self.missing, self.known = {}, [], {}
        for key, pv in _section(desc, "physical_volumes").items():
            if not isinstance(pv, dict):
                continue
            p = here.get(_bare(pv.get("id")))
            if p is None:
                self.missing.append((key, str(pv.get("id")),
                                     str(pv.get("device") or "")))
                continue
            start = p.offset + _number(pv, "pe_start") * SECTOR
            self.places[key] = (p, start, _number(pv, "pe_count"))

    def segments(self, name):
        lv = self.volumes[name]
        out = []
        for key, seg in lv.items():
            if isinstance(seg, dict) and re.match(r"segment\d+$", key):
                out.append((_number(seg, "start_extent"),
                            _number(seg, "extent_count"), seg))
        out.sort(key=lambda s: s[0])
        at = 0
        for start, count, _ in out:
            if start != at or not count:
                raise Refused("its description does not add up")
            at += count
        if not out:
            raise Refused("its description names no extents")
        return out

    def size(self, name):
        return sum(c for _, c, _ in self.segments(name)) * self.extent

    def _area(self, where, first, length, depth):
        """Pieces of `length` bytes from extent `first` of a physical volume
        or of a volume that is not shown."""
        if where in self.places:
            p, start, count = self.places[where]
            at = first * self.extent
            if at + length > count * self.extent or \
                    start + at + length > p.offset + p.size:
                raise Refused("a part of it lies past the end of its disk")
            return [(0, start + at, length)]
        for key, uuid, device in self.missing:
            if key == where:
                raise Refused("a part of it is on a disk that is not in this "
                              "image (physical volume %s%s)" % (
                                  uuid, ", last seen as " + device
                                  if device else ""))
        if where not in self.volumes:
            raise Refused("its description names a disk that the volume "
                          "group does not have")
        return cut(self.pieces(where, depth + 1), first * self.extent, length)

    def pieces(self, name, depth=0):
        """Where a volume's bytes are; raises Refused where that cannot be
        said plainly."""
        # Worked out once for each volume: a description can use one volume
        # many times over, or in itself.
        got = self.known.get(name)
        if got is None:
            self.known[name] = Refused("its description refers to itself")
            self.reading.append(name)
            try:
                got = self._pieces(name, depth)
            except Refused as exc:
                got = exc
            self.reading.pop()
            self.known[name] = got
        if self.reading:                # it goes for what is made of it too
            for text in self.notes.get(name, ()):
                self.note(text)
        if isinstance(got, Refused):
            raise got
        return got

    def note(self, text):
        """Say `text` of the volume that is being worked out."""
        held = self.notes.setdefault(self.reading[-1], [])
        if text not in held:
            held.append(text)

    def _pieces(self, name, depth):
        from . import lvmcache, lvmraid
        if depth > MAX_DEPTH:
            raise Refused("its description nests too deep")
        out = []
        for start, count, seg in self.segments(name):
            kind = str(seg.get("type")).split("+")[0]
            length = count * self.extent
            if kind in ("striped", "linear"):
                got = self._striped(seg, count, depth)
            elif kind == "mirror":
                got = self._first_copy(seg.get("mirrors"), 2, length, depth)
            elif kind.startswith("raid"):
                got = lvmraid.pieces(self, seg, kind, length, depth)
            elif kind == "cache":
                got = lvmcache.cached(self, seg, length, depth)
            elif kind == "writecache":
                got = lvmcache.written(self, seg, length, depth)
            elif kind == "zero":
                got = [(0, None, length)]
            elif kind == "snapshot":
                got = self._snapshot(seg, length, depth)
            elif kind == "thin":
                got = self._thin(seg, length, depth)
            else:
                raise Refused(NOT_READ.get(kind) or
                              "volumes of type %s are not read" % kind)
            base = start * self.extent
            out.extend((base + a, b, n) for a, b, n in got)
            if len(out) > MAX_PIECES:
                raise Refused("it is in too many pieces")
        return joined(out)

    def _striped(self, seg, count, depth):
        areas = seg.get("stripes")
        n = _number(seg, "stripe_count")
        if not isinstance(areas, list) or not n or len(areas) != 2 * n or \
                count % n or not all(isinstance(e, int) and e >= 0
                                     for e in areas[1::2]):
            raise Refused("its description does not add up")
        each = count // n * self.extent
        legs = [self._area(areas[2 * i], areas[2 * i + 1], each, depth)
                for i in range(n)]
        if n == 1:
            return legs[0]
        chunk = _number(seg, "stripe_size") * SECTOR
        if not chunk or each % chunk:
            raise Refused("its description does not add up")
        from .lvmraid import Stripes
        return [(0, Spot(Stripes(self.source, legs, chunk)), each * n)]

    def _first_copy(self, areas, step, length, depth):
        """The first copy of a mirrored volume that is whole."""
        why = Refused("its description does not add up")
        if not isinstance(areas, list) or len(areas) % step:
            raise why
        for i in range(0, len(areas), step):
            first = areas[i + 1] if step == 2 else 0
            if not isinstance(first, int) or first < 0:
                raise why
            try:
                return self._area(areas[i], first, length, depth)
            except Refused as exc:
                why = exc
        raise why

    def records(self, name):
        """Where the records that place a snapshot or thin volume start, or
        None for a volume of another kind."""
        _, _, seg = self.segments(name)[0]
        if seg.get("type") == "snapshot":
            held = seg.get("cow_store")
        elif seg.get("type") == "thin":
            held = self.segments(seg.get("thin_pool"))[0][2].get("metadata")
        else:
            return None
        return min(spans(self.pieces(held)))[0]

    def held_in(self, name):
        """The hidden volumes that a volume is kept in, and those that they
        are."""
        out, todo = set(), [name]
        while todo:
            for seg in self.volumes[todo.pop()].values():
                if not isinstance(seg, dict):
                    continue
                for k, v in seg.items():
                    for held in v if isinstance(v, list) else [v]:
                        if isinstance(held, str) and held not in out and \
                                held in self.volumes and held != name and (
                                    k not in ("origin", "external_origin") or
                                    not self.visible(held)):
                            out.add(held)
                            todo.append(held)
        return out

    def merging(self, name):
        """Whether a snapshot was being put back over this volume."""
        for other in self.volumes:
            for key, seg in self.volumes[other].items():
                if isinstance(seg, dict) and "merging_store" in seg and \
                        seg.get("origin") == name:
                    return True
        return False

    def _part(self, name, depth):
        """The pieces of another volume this one is made of."""
        if name not in self.volumes:
            raise Refused("its description names a volume that the group "
                          "does not have")
        return self.pieces(name, depth + 1)

    def _snapshot(self, seg, length, depth):
        from . import lvmcow
        if "merging_store" in seg:
            raise Refused("Linux was putting it back over its origin")
        origin = self._part(seg.get("origin"), depth)
        store = self._part(seg.get("cow_store"), depth)
        return lvmcow.snapshot(PieceReader(self.source, store), store,
                               cut(origin, 0, length))

    def _thin(self, seg, length, depth):
        from . import lvmcow
        under = None
        if "external_origin" in seg:
            under = self._part(seg["external_origin"], depth)
            self.note("What was never written to it is read from %s/%s, the "
                      "volume it was made over." % (
                          self.name, seg["external_origin"]))
        name = seg.get("thin_pool")
        got = self.pools.get(name)
        if got is None:
            try:
                if name not in self.volumes:
                    raise Refused("its thin pool is not described")
                pool = self.segments(name)[0][2]
                if pool.get("type", "thin-pool") != "thin-pool":
                    # A NAS maker's own, for instance.
                    raise Refused("its thin pool is of type %s, which is not "
                                  "read" % pool["type"])
                before = len(self.notes.get(self.reading[-1], ()))
                got = lvmcow.ThinPool(
                    PieceReader(self.source,
                                self._part(pool.get("metadata"), depth)),
                    self._part(pool.get("pool"), depth))
                self.notes[name] = self.notes.get(self.reading[-1],
                                                  [])[before:]
            except Refused as exc:
                got = exc
            self.pools[name] = got
        if isinstance(got, Refused):
            raise got
        for text in self.notes.get(name, ()):
            self.note(text)
        return got.pieces(seg.get("device_id"), length, under)

    def snapshots(self):
        """{store: (volume, origin)}: a snapshot goes by the name of its store,
        which is hidden, and is described by a volume with a made-up name."""
        out = {}
        for name in self.volumes:
            try:
                segs = self.segments(name)
            except (Refused, LvmError):
                continue
            for _, _, seg in segs:
                if seg.get("type") == "snapshot":
                    out[str(seg.get("cow_store",
                                    seg.get("merging_store")))] = (
                        name, str(seg.get("origin")))
        return out

    def visible(self, name):
        status = self.volumes[name].get("status")
        return isinstance(status, list) and "VISIBLE" in status

    def owners(self):
        """[(position, length, volume)] of every extent that is given to a
        volume, in order of position. A hidden volume's extents go by its own
        name, which says what they are for."""
        out = []
        for name in self.volumes:
            try:
                segs = self.segments(name)
            except (Refused, LvmError):
                continue
            for _, count, seg in segs:
                areas = seg.get("stripes")
                if areas is None:
                    areas = seg.get("mirrors")
                if not isinstance(areas, list):
                    continue
                n = len(areas) // 2
                each = count if seg.get("type") == "mirror" else \
                    count // max(1, n)
                for i in range(n):
                    if areas[2 * i] not in self.places or \
                            not isinstance(areas[2 * i + 1], int):
                        continue
                    _, start, _ = self.places[areas[2 * i]]
                    out.append((start + areas[2 * i + 1] * self.extent,
                                each * self.extent, name))
        return sorted(out)


def joined(pieces):
    out = []
    for a, b, n in pieces:
        if out and out[-1][0] + out[-1][2] == a and (
                out[-1][1] is None if b is None else
                out[-1][1] is not None and out[-1][1] + out[-1][2] == b):
            out[-1] = (out[-1][0], out[-1][1], out[-1][2] + n)
        else:
            out.append((a, b, n))
    return out


def cut(pieces, at, length):
    """The part of `pieces` from `at`, counted from there."""
    out, end = [], at + length
    i = max(0, bisect.bisect_right(pieces, (at + 1,)) - 1)
    while i < len(pieces) and pieces[i][0] < end:
        a, b, n = pieces[i]
        lo, hi = max(a, at), min(a + n, end)
        if lo < hi:
            out.append((lo - at, None if b is None else b + (lo - a), hi - lo))
        i += 1
    if sum(n for _, _, n in out) != length:
        raise Refused("its description does not add up")
    return out


class PieceReader:
    """A volume that lies in several places in an image, read as one."""

    def __init__(self, source, pieces, label=""):
        self.source = source
        self.pieces = [tuple(p) for p in pieces]
        self.starts = [p[0] for p in self.pieces]
        self.size = self.pieces[-1][0] + self.pieces[-1][2]
        self.label = label
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = []
        i = bisect.bisect_right(self.starts, offset) - 1
        while length:
            a, b, n = self.pieces[i]
            take = min(length, a + n - offset)
            got = b"\0" * take if b is None else \
                b.body.read_at(b.at + offset - a, take) \
                if isinstance(b, Spot) else \
                self.source.read_at(b + offset - a, take)
            out.append(got)
            if len(got) < take:
                break       # a cut image: never close up the hole
            offset += take
            length -= take
            i += 1
        return b"".join(out)

    def place(self, offset):
        """Where a byte of the volume is in the image (None if nowhere), and
        how many bytes follow it there."""
        if not 0 <= offset < self.size:
            return None
        a, b, n = self.pieces[bisect.bisect_right(self.starts, offset) - 1]
        if isinstance(b, Spot):
            at, left = b.body.place(b.at + offset - a)
            return at, min(left, a + n - offset)
        return None if b is None else b + offset - a, a + n - offset

    def position(self, offset):
        got = self.place(offset)
        return got and got[0]


def groups(source, places):
    """([Group], [(offset, Physical or None, why it is in no group)]) for the
    physical volumes at `places`, [(offset, size)]."""
    physicals, alone = [], []
    for offset, size in places:
        try:
            physicals.append(Physical(source, offset, size))
        except (LvmError, struct.error, RecursionError) as exc:
            alone.append((offset, None, str(exc)))
    # Each volume's metadata covers the whole group, so one that has none, or
    # has an older description, is spoken for by the newest of the others.
    best = {}
    for p in physicals:
        if p.group is None:
            continue
        key = _bare(p.group.get("id"))
        if key not in best or p.group.get("seqno", 0) > \
                best[key].group.get("seqno", 0):
            best[key] = p
    out, taken = [], set()
    for p in best.values():
        try:
            g = Group(p.name, p.group, physicals, source)
        except LvmError as exc:
            alone.append((p.offset, p, str(exc)))
            taken.add(p.offset)
            continue
        out.append(g)
        taken.update(q.offset for q, _, _ in g.places.values())
    for p in physicals:
        if p.offset not in taken:
            alone.append((p.offset, p, _why_alone(p, physicals, taken)))
    return out, alone


def across(paths, sets, opener):
    """The volume groups whose disks are among the images at `paths` and the
    RAID `sets`, definitions of ones made of those images. Returns those that
    need more than one of them, as mdraid.sets does, and the names of the
    images that hold an LVM2 disk themselves."""
    from . import volume
    from .raid import RaidError, RaidImage
    found, on = [], set()
    # Sets first: a mirror is taken as a whole, not as one of its disks.
    for member in [{"set": d} for d in sets] + [
            {"path": path} for path in paths]:
        made = member.get("set")
        name = made["name"] if made else \
            member["path"].replace("\\", "/").rsplit("/", 1)[-1]
        try:
            img = RaidImage(made, opener) if made else opener(member["path"])
        except RaidError:
            continue                    # said when the set is assembled
        try:
            layout = volume.Layout(volume._scan(img))
            volume.open_md(img, layout)
            here = [(p["offset"], p["size"]) for p in layout["partitions"]
                    if p.get("detected") == "LVM2"]
            for at, size in here:
                try:
                    found.append((member, name, Physical(img, at, size)))
                except (LvmError, struct.error, RecursionError):
                    continue
        finally:
            getattr(img, "close", lambda: None)()
        if here and not made:
            on.add(name)
    best = {}
    for _, _, p in found:
        if p.group is not None:
            key = _bare(p.group.get("id"))
            if key not in best or p.seqno > best[key].seqno:
                best[key] = p
    return [g for g in (_across(p, found) for p in best.values()) if g], on


def _across(newest, found):
    """One group: None if one image holds all that is here of it."""
    wanted = [pv for pv in _section(newest.group,
                                    "physical_volumes").values()
              if isinstance(pv, dict)]
    members, notes, gone = [], [], []
    for pv in wanted:
        held = [f for f in found if _bare(f[2].uuid) == _bare(pv.get("id"))]
        if not held:
            gone.append(str(pv.get("device") or pv.get("id")))
            continue
        # The first of the newest: a set comes before its own disks.
        member, name, p = max(held, key=lambda f: f[2].seqno)
        if member not in members:
            members.append(member)
        old = [f for f in held if f[0] is not member and "set" not in member]
        if old:
            notes.append("%s and %s are copies of one disk. The first is "
                         "used." % (name, " and ".join(f[1] for f in old)))
    if len(members) < 2 and not gone:
        return None
    short = {"incomplete": members} if gone else {}
    if gone:
        notes.append(
            "%d of the group's %d disks %s not among these images (Linux knew "
            "%s as %s). Volumes with a part there cannot be read." % (
                len(gone), len(wanted), "is" if len(gone) == 1 else "are",
                "it" if len(gone) == 1 else "them", ", ".join(gone)))
    return {"title": "LVM volume group %s, over %d disks" % (
                newest.name, len(wanted)),
            "definition": {"name": str(newest.name)[:80], "level": "lvm",
                           "members": members} if len(members) > 1 else None,
            "notes": notes, "members": [], **short}
