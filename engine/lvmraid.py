"""LVM2 volumes in stripes and on LVM's own RAID.

LVM leaves RAID to the same kernel code as Linux md, and the layouts are the
same (engine/raid.py). Each part of a volume is a pair of hidden volumes: its
data, and one extent that starts with the kernel's own record of the set. That
says which parts it had given up on or not yet brought up to date, and those
are not read as if they were current: Linux would not read them either."""

import struct

from .lvm import Body, PieceReader, Refused, Spot, spans
from .raid import RaidError, RaidImage

SECTOR = 512
MAGIC = 0x64526D44                              # "DmRd"
DONE = (1 << 64) - 1
RESHAPING = 1

# How LVM names the layouts; what it calls RAID 4 has its parity first.
LAYOUTS = {
    "raid4": (5, "parity-first"),
    "raid5": (5, "left-symmetric"), "raid5_ls": (5, "left-symmetric"),
    "raid5_la": (5, "left-asymmetric"), "raid5_rs": (5, "right-symmetric"),
    "raid5_ra": (5, "right-asymmetric"), "raid5_n": (5, "parity-last"),
    "raid6": (6, "ddf-zero-restart"), "raid6_zr": (6, "ddf-zero-restart"),
    "raid6_nr": (6, "ddf-N-restart"), "raid6_nc": (6, "ddf-N-continue"),
    "raid6_ls_6": (6, "left-symmetric-6"),
    "raid6_la_6": (6, "left-asymmetric-6"),
    "raid6_rs_6": (6, "right-symmetric-6"),
    "raid6_ra_6": (6, "right-asymmetric-6"),
    "raid6_n_6": (6, "parity-last-6"),
    "raid10": (10, "near=2"), "raid10_near": (10, "near=2"),
}


class Stripes(Body):
    """Chunks from each of `legs`, lists of pieces, in turn."""

    def __init__(self, source, legs, chunk):
        super().__init__(source)
        self.legs = legs
        self.readers = [PieceReader(source, leg) for leg in legs]
        self.chunk = chunk
        self.size = sum(r.size for r in self.readers)

    def _find(self, offset):
        number, within = divmod(offset, self.chunk)
        row, i = divmod(number, len(self.legs))
        return self.readers[i], row * self.chunk + within

    def place(self, offset):
        leg, at = self._find(offset)
        where, left = leg.place(at)
        return where, min(left, self.chunk - offset % self.chunk)

    def missing(self, offset, length):
        leg, at = self._find(offset)
        return leg.read_at(at, length)

    def spans(self):
        return [s for leg in self.legs for s in spans(leg)]


class Parts(Body):
    """A RAID volume over `legs`, lists of pieces, None for one that is not
    here or not to be read."""

    def __init__(self, source, legs, starts, level, chunk, layout, size):
        super().__init__(source)
        self.legs = legs
        readers = {str(i): PieceReader(source, leg)
                   for i, leg in enumerate(legs) if leg is not None}
        try:
            self.set = RaidImage({
                "name": "lvm", "level": level, "chunk": chunk,
                "layout": layout, "size": size, "members": [
                    {"path": None if leg is None else str(i),
                     "offset": starts[i]} for i, leg in enumerate(legs)]},
                lambda path: readers[path.replace("\\", "/").rsplit(
                    "/", 1)[-1]])
        except (RaidError, ValueError) as exc:
            raise Refused(str(exc).rstrip("."))
        if self.set.size != size:
            raise Refused("its description does not add up")
        self.starts = starts
        self.readers = [readers.get(str(i)) for i in range(len(legs))]
        self.size = size

    def place(self, offset):
        i, at, left, _ = self.set.find(offset)
        leg = self.readers[i]
        if leg is None:
            return None, left
        where, more = leg.place(self.starts[i] + at)
        return where, min(left, more)

    def missing(self, offset, length):
        # Worked out from the other parts, or a part's own bytes that are in
        # no one place.
        return self.set.read_at(offset, length)

    def spans(self):
        return [s for leg in self.legs if leg is not None
                for s in spans(leg)]


class Record:
    """What the kernel wrote at the start of a part's own extent."""

    def __init__(self, d):
        (self.magic, _, self.devices, self.position, self.events, self.failed,
         self.recovered, self.synced) = struct.unpack_from("<4I4Q", d)
        self.flags = struct.unpack_from("<I", d, 60)[0]
        self.start = struct.unpack_from("<Q", d, 96)[0]


def _record(group, name, depth):
    try:
        d = PieceReader(group.source, group._part(name, depth)).read_at(
            0, SECTOR)
    except Refused:
        return None
    if len(d) < SECTOR:
        return None
    got = Record(d)
    return got if got.magic == MAGIC else None


def pieces(group, seg, kind, length, depth):
    """Pieces of a RAID segment of `length` bytes, of a volume of `group`."""
    wrong = Refused("its description does not add up")
    held = seg.get("raids")
    if held is None:
        held = seg.get("raid0_lvs")
        pairs = [(None, name) for name in held or ()]
    elif isinstance(held, list) and not len(held) % 2:
        pairs = list(zip(held[::2], held[1::2]))
    else:
        raise wrong
    if not isinstance(held, list) or not pairs or \
            not all(isinstance(name, str) for name in held):
        raise wrong
    legs, gone, why = [], [], None
    for _, data in pairs:
        try:
            legs.append(group._part(data, depth))
        except Refused as exc:
            legs.append(None)
            gone.append(data)
            why = why or exc
    if kind.startswith("raid0"):
        if why:
            raise why
        chunk = seg.get("stripe_size")
        each = length // len(legs)
        if not isinstance(chunk, int) or chunk <= 0 or \
                length % len(legs) or each % (chunk * SECTOR) or \
                any(leg[-1][0] + leg[-1][2] != each for leg in legs):
            raise wrong
        return [(0, Spot(Stripes(group.source, legs, chunk * SECTOR)),
                 length)]

    records = [_record(group, name, depth) for name, _ in pairs]
    known = [r for r in records if r]
    newest = max(known, key=lambda r: r.events) if known else None
    behind = []
    if newest is None:
        group.note("The kernel's own record of this RAID volume cannot be "
                   "read, so whether a part of it was out of date is not "
                   "known.")
    else:
        if newest.flags & RESHAPING:
            raise Refused("Linux was changing its layout, and part of it is "
                          "still in the old one")
        for i, (r, (_, data)) in enumerate(zip(records, pairs)):
            if legs[i] is not None and (
                    i < 64 and newest.failed >> i & 1 or
                    r and r.recovered != DONE or
                    r and r.position != i):
                behind.append(data)
                legs[i] = None
    here = [i for i, leg in enumerate(legs) if leg is not None]
    if behind:
        why = Refused("%s out of date when the disks were last used%s" % (
            " and ".join(behind) + (" was" if len(behind) == 1 else " were"),
            ", and %s" % why if why else ""))
    if not here:
        raise why
    if kind == "raid1":
        used = here[0]
        if gone or behind:
            group.note(_without(gone, behind) + "%s is read." %
                       pairs[used][1] + (
                " If it had been given up on before the disks were last "
                "used, only what is missing would say so." if gone else ""))
        if legs[used][-1][0] + legs[used][-1][2] < length:
            raise wrong
        from .lvm import cut
        return cut(legs[used], 0, length)

    if kind not in LAYOUTS:
        raise Refused("volumes of type %s are not read" % kind)
    level, layout = LAYOUTS[kind]
    spare = {5: 1, 6: 2}.get(level)
    if spare is not None and len(legs) - len(here) > spare:
        raise why
    chunk = seg.get("stripe_size")
    if not isinstance(chunk, int) or chunk <= 0:
        raise wrong
    # Room that a change of layout needed, and that is still there: it is
    # counted in the volume, but holds nothing of it, and the data can start
    # after it.
    room = seg.get("reshape_count", 0)
    if not isinstance(room, int) or room < 0 or level == 10 and room:
        raise wrong
    length -= room * group.extent * (len(legs) - (spare or 0))
    if length <= 0:
        raise wrong
    starts = [(r or newest).start * SECTOR if newest else 0 for r in records]
    try:
        body = Parts(group.source, legs, starts, level, chunk * SECTOR,
                     layout, length)
    except Refused as exc:
        raise why or exc
    if gone or behind:
        group.note(_without(gone, behind) + (
            "Each chunk is read from a copy of it that is." if level == 10
            else "What was there is worked out from the other parts and "
                 "their parity, and has no place in the image."))
    if newest and newest.synced != DONE and level != 10 and (gone or behind):
        group.note("Linux had not finished working out the parity, so what "
                   "is rebuilt from it can be wrong.")
    return [(0, Spot(body), length)]


def _without(gone, behind):
    out = []
    if gone:
        out.append("%s %s not in this image." % (
            " and ".join(gone), "is" if len(gone) == 1 else "are"))
    if behind:
        out.append("%s %s out of date when the disks were last used, and %s "
                   "not read." % (
                       " and ".join(behind),
                       "was" if len(behind) == 1 else "were",
                       "is" if len(behind) == 1 else "are"))
    return " ".join(out) + " "
