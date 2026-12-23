"""The devices of a ZFS pool as one: which image is which, and where a block
is on them, from OpenZFS's vdev_raidz.c and vdev_mirror.c.

A pool's space is in groups of devices, and an address counts within one. In
a mirror that is the place on each side. In RAID-Z it counts over all the
devices, a sector of each in turn, with the space for parity in it. Here the
groups are laid one after another behind the labels of one device, so each
sector of the pool has one place.

A block of RAID-Z starts at any sector, and takes a column on each device it
needs: the parity first, then the data, each column in order from the top."""

import itertools

from .zpool import START, label_of

KINDS = ("disk", "file", "mirror", "replacing", "spare", "raidz")
MB = 1 << 20
MAX_TRIES = 600

_EXP, _LOG = [], [0] * 256
_x = 1
for _i in range(255):
    _EXP.append(_x)
    _LOG[_x] = _i
    _x = _x << 1 ^ (0x11D if _x & 0x80 else 0)
_EXP += _EXP
_TIMES = {}


def _mul(a, b):
    return _EXP[_LOG[a] + _LOG[b]] if a and b else 0


def _times(n, data):
    if n == 1:
        return data
    if n not in _TIMES:
        _TIMES[n] = bytes(_mul(n, b) for b in range(256))
    return data.translate(_TIMES[n])


def _xor(a, b):
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")
            ).to_bytes(len(a), "little")


def rebuild(data, parity, count):
    """Fills in the columns of `data` that are None, all of one length, from
    as many of `parity`, {which: column}. `count` is how many columns there
    are. The parity is a sum of the columns, each times 1, 2 or 4 to the
    power of how many follow it."""
    lost = [i for i, d in enumerate(data) if d is None]
    rows = []
    for which, column in sorted(parity.items())[:len(lost)]:
        for i, d in enumerate(data):
            if d is not None:
                column = _xor(column, _times(
                    _EXP[which * (count - 1 - i) % 255], d))
        rows.append(([_EXP[which * (count - 1 - i) % 255] for i in lost],
                     column))
    if len(rows) < len(lost):
        raise ValueError("Too many devices are missing.")
    for n in range(len(lost)):
        at = next((r for r in range(n, len(rows)) if rows[r][0][n]), None)
        if at is None:
            raise ValueError("The parity cannot be solved.")
        rows[n], rows[at] = rows[at], rows[n]
        back = _EXP[255 - _LOG[rows[n][0][n]]]
        rows[n] = [_mul(back, f) for f in rows[n][0]], _times(back,
                                                              rows[n][1])
        for r in range(len(rows)):
            f = rows[r][0][n]
            if r != n and f:
                rows[r] = ([a ^ _mul(f, b) for a, b in zip(
                    rows[r][0], rows[n][0])],
                    _xor(rows[r][1], _times(f, rows[n][1])))
    out = list(data)
    for i, (_, column) in zip(lost, rows):
        out[i] = column
    return out


class Group(object):
    """One top-level group of devices."""

    def __init__(self, tree, found):
        self.id = tree.get("id") or 0
        self.kind = str(tree.get("type"))
        self.log = bool(tree.get("is_log"))
        self.ashift = tree.get("ashift") or 9
        self.sector = 1 << self.ashift
        self.size = tree.get("asize") or 0
        self.parity = tree.get("nparity") or 0
        self.base = START
        kids = [k for k in tree.get("children") or ()
                if isinstance(k, dict)]
        if not 9 <= self.ashift <= 16:
            raise ValueError("The ZFS label's sizes do not agree.")
        if self.kind == "raidz":
            if not 1 <= self.parity <= 3 or not self.parity < len(kids) <= 255:
                raise ValueError("The ZFS label's sizes do not agree.")
            if "raidz_expanding" in tree:
                raise ValueError("A device was being added to a RAID-Z group "
                                 "of this ZFS pool, and its content is part "
                                 "in the old places and part in the new. "
                                 "Strata does not read that.")
            self.sides = [self._sides(k, found) for k in kids]
        else:
            self.sides = [self._sides(tree, found)]
        # When devices were added to it. Older blocks keep the narrower form.
        self.grown = [t for t in tree.get("raidz_expand_txgs") or ()
                      if isinstance(t, int)]
        self.devices = sum(1 for _ in _leaves(tree))
        self.present = sum(len(s) for s in self.sides)
        self.absent = sum(1 for s in self.sides if not s)
        self.readable = self.absent <= self.parity

    @staticmethod
    def _sides(tree, found):
        """The devices here that hold the same: the sides of a mirror, or a
        disk and the one that is to replace it. The one with the newest
        label is first, as the others may have been left behind."""
        out = [found[g] for g in (v.get("guid") for v in _leaves(tree))
               if g in found]
        return [d.source for d in sorted(out, key=lambda d: -d.txg)]

    # --- the group's space as it is -------------------------------------------------

    def raw(self, at, length):
        """Bytes of the group's space, with zeros for what is missing."""
        if self.kind != "raidz":
            return self._side(self.sides[0], at, length)
        s, n = self.sector, len(self.sides)
        first, end = at // s, -(-(at + length) // s)
        top, rows = first // n, -(-end // n) - first // n
        out = bytearray(rows * n * s)
        for i, side in enumerate(self.sides):
            if not side:
                continue
            column = self._side(side, top * s, rows * s)
            for r in range(rows):
                to = (r * n + i) * s
                out[to:to + s] = column[r * s:r * s + s]
        skip = at - top * n * s
        return bytes(out[skip:skip + length])

    @staticmethod
    def _side(side, at, length, which=0):
        got = side[which].read_at(START + at, length) if side else b""
        return got + bytes(length - len(got))

    # --- a block --------------------------------------------------------------------

    def _columns(self, at, size, birth):
        """[[sector of the group]] of each column of a block, the parity
        first."""
        count = -(-size // self.sector)
        width = len(self.sides) - len(self.grown) + sum(
            1 for t in self.grown if t <= birth)
        start = at // self.sector
        each, over = divmod(count, width - self.parity)
        used = width if each else over + self.parity
        out = [[start + c + r * width for r in range(
            each + (1 if over and c < over + self.parity else 0))]
            for c in range(used)]
        if self.parity == 1 and at & MB:
            # So that not all the parity is on one device.
            out[0], out[1] = out[1], out[0]
        return out

    def where(self, at, size, birth):
        """[(place, length)] of a block's own content."""
        if self.kind != "raidz":
            return [(self.base + at, size)]
        out, s = [], self.sector
        for column in self._columns(at, size, birth)[self.parity:]:
            for n in column:
                take = min(s, size)
                size -= take
                if out and out[-1][0] + out[-1][1] == self.base + n * s:
                    out[-1] = out[-1][0], out[-1][1] + take
                elif take:
                    out.append((self.base + n * s, take))
        return out

    def forms(self, at, size, birth):
        """A block's content, as it is, and then as it would be if one or
        more devices were wrong."""
        if not self.readable:
            return
        if self.kind != "raidz":
            for which in range(len(self.sides[0])):
                yield self._side(self.sides[0], at, size, which)
            return
        columns = self._columns(at, size, birth)
        s, n = self.sector, len(self.sides)
        if at // s * s != at or max(c[-1] for c in columns) * s >= self.size:
            return
        got = []
        for column in columns:
            # The sectors of a column follow each other on one device, but
            # not of a block from before the group had this many. What is on
            # a missing one is left out later.
            if all(c % n == column[0] % n for c in column):
                got.append(self._side(self.sides[column[0] % n],
                                      column[0] // n * s, len(column) * s))
            else:
                got.append(b"".join(self._side(
                    self.sides[c % n], c // n * s, s) for c in column))
        yield from self._solve(columns, got, size)

    def _solve(self, columns, got, size):
        n, s, p = len(self.sides), self.sector, self.parity
        tall = max(len(c) for c in columns)
        gone = [i for i, side in enumerate(self.sides) if not side]
        # Each row is worked out for itself, as in a block from before the
        # group was made wider a device has not the same column in each.
        sectors = [[got[c][r * s:r * s + s] for r in range(len(column))]
                   for c, column in enumerate(columns)]
        tries = 0
        for extra in range(p - len(gone) + 1):
            for more in itertools.combinations(
                    [d for d in range(n) if d not in gone], extra):
                bad = set(gone) | set(more)
                for skip in range(p):
                    try:
                        yield self._with(columns, sectors, bad, tall, skip,
                                         size)
                    except ValueError:
                        break
                    tries += 1
                    if tries > MAX_TRIES:
                        return
                    if not bad:
                        break

    def _with(self, columns, sectors, bad, tall, skip, size):
        """The content with what is on the devices in `bad` worked out, and
        the first `skip` columns of parity left out."""
        n, s, p = len(self.sides), self.sector, self.parity
        out = [[None] * len(c) for c in columns[p:]]
        for r in range(tall):
            data, parity, lost = [], {}, 0
            for c, column in enumerate(columns):
                here = r < len(column)
                good = here and column[r] % n not in bad
                if c < p:
                    if good and c >= skip:
                        parity[c] = sectors[c][r]
                elif not here:
                    data.append(bytes(s))       # counts as zeros
                else:
                    data.append(sectors[c][r] if good else None)
                    lost += not good
            if lost:
                data = rebuild(data, parity, len(data))
            elif skip and not bad:
                raise ValueError("Nothing to work out.")
            for c, piece in enumerate(data):
                if r < len(out[c]):
                    out[c][r] = piece
        return b"".join(b"".join(c) for c in out)[:size]


def _leaves(tree):
    kids = [k for k in tree.get("children") or () if isinstance(k, dict)]
    if not kids:
        yield tree
    for k in kids:
        for v in _leaves(k):
            yield v


class Device(object):
    """One image, and where on it the pool's device starts."""

    def __init__(self, source, offset=None):
        from ..ewf import OffsetReader
        self.config = None
        starts = [(offset, source.size - offset)] if offset is not None \
            else self._starts(source)
        for at, size in starts:
            here = OffsetReader(source, at, size)
            config = label_of(here)
            if config is not None:
                self.offset, self.source, self.config = at, here, config
                break
        else:
            raise ValueError("it has no ZFS label")
        self.guid = config.get("guid")
        self.txg = config.get("txg") or 0
        tree = config.get("vdev_tree")
        self.tree = tree if isinstance(tree, dict) and "name" in config \
            else None

    @staticmethod
    def _starts(source):
        from .. import volume
        yield 0, source.size
        for p in volume.scan(source).get("partitions") or []:
            if p.get("offset") and p.get("size"):
                yield p["offset"], p["size"]


class Disks(object):
    """The whole pool. Reads as one long device: the labels of the device
    whose label is the newest, and then the space of each group."""

    def __init__(self, devices):
        """`devices` is [(what to call it, Device)]."""
        self.findings = []
        self.used, found = [], {}
        pools = {}
        for name, d in devices:
            if d.tree is None:
                self.findings.append(
                    "%s is a spare or a cache of a ZFS pool. It holds none of "
                    "the pool's files, and is not used." % name)
                continue
            pools.setdefault(d.config.get("pool_guid"), []).append((name, d))
        if not pools:
            raise ValueError("None of these is a device that holds a ZFS "
                             "pool's files.")
        if len(pools) > 1:
            raise ValueError("These are of different ZFS pools: %s." %
                             "; ".join("%s (%s)" % (
                                 rows[0][1].config.get("name"),
                                 ", ".join(n for n, _ in rows))
                                 for rows in pools.values()))
        rows, = pools.values()
        for name, d in rows:
            if d.guid in found:
                raise ValueError("%s is the same device of the pool as "
                                 "another one given." % name)
            found[d.guid] = d
        self.main = max((d for _, d in rows), key=lambda d: d.txg)
        behind = [n for n, d in rows if d.txg < self.main.txg - 1]
        if behind:
            self.findings.append(
                "The label of %s is older than the others'. It may have been "
                "taken out of the pool, and have old content. Each block is "
                "checked, so what does not match is not used where there is "
                "another copy or parity." % ", ".join(behind))
        config = self.main.config
        self.name = config.get("name") or ""
        self.groups, trees = {}, {}
        for _, d in sorted(rows, key=lambda r: r[1].txg):
            trees[d.tree.get("id") or 0] = d.tree
        self.count = max(config.get("vdev_children") or 1, len(trees))
        size = START
        for at, tree in sorted(trees.items()):
            if tree.get("type") not in KINDS:
                raise ValueError("Strata does not read ZFS pools with this "
                                 "kind of group: %s." % tree.get("type"))
            g = self.groups[at] = Group(tree, found)
            g.base = size
            size += -(-g.size // MB) * MB
            if not g.readable:
                self.findings.append(
                    "%d of the %d devices of RAID-Z group %d are missing, "
                    "and it can be read with at most %d missing. Nothing on "
                    "it can be read." % (g.absent, len(g.sides), at + 1,
                                         g.parity))
            elif g.absent:
                self.findings.append(
                    "%d of the %d devices of RAID-Z group %d %s missing. What "
                    "was on %s is worked out from the parity." % (
                        g.absent, len(g.sides), at + 1,
                        "is" if g.absent == 1 else "are",
                        "it" if g.absent == 1 else "them"))
            elif g.present < g.devices:
                self.findings.append(
                    "%d of the %d devices of group %d are here. The others "
                    "hold copies of the same." % (g.present, g.devices,
                                                  at + 1))
        self.size = size
        missing = self.count - len(self.groups)
        if missing > 0:
            self.findings.append(
                "The pool has %d groups of devices and %d of them %s not "
                "here. Files with a part there cannot be read." % (
                    self.count, missing, "is" if missing == 1 else "are"))

    def group_at(self, offset):
        for g in self.groups.values():
            if g.base <= offset < g.base + g.size:
                return g
        return None

    def read_at(self, offset, length):
        out = []
        if offset < 0:
            return b""
        end = min(offset + length, self.size)
        while offset < end:
            if offset < START:
                n = min(end, START) - offset
                got = self.main.source.read_at(offset, n)
                out.append(got + bytes(n - len(got)))
            else:
                g = self.group_at(offset)
                if g is None:           # between two groups
                    n = min(end, -(-(offset + 1) // MB) * MB) - offset
                    out.append(bytes(n))
                else:
                    n = min(end, g.base + g.size) - offset
                    out.append(g.raw(offset - g.base, n) if g.readable
                               else bytes(n))
            offset += n
        return b"".join(out)

    def describe(self):
        """What the pool is made of, a line for each group."""
        out = []
        for at, g in sorted(self.groups.items()):
            what = "RAID-Z%d" % g.parity if g.kind == "raidz" else \
                "mirror" if g.devices > 1 else "single device"
            out.append("%s, %d of %d devices%s" % (
                what, g.present, g.devices, ", for the log" if g.log else ""))
        return out
