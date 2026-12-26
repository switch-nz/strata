"""What Linux md (mdadm) writes on each member of a RAID set, which says how
the set is put together.

Version 1 superblocks are little-endian, near the start of the member (1.1 at
its first byte, 1.2 at 4 KB) or near its end (1.0). Version 0.90 ones are in
the byte order of the machine that wrote them, in the last whole 64 KB but
one. Each carries a checksum, and version 1 its own position, so one left over
in a place where another device ended is not taken for this one's.

Nothing is put together here: `sets` turns what is on several members into
definitions for engine/raid.py, with what does not fit said."""

import struct

from .raid import (FIVE_LAYOUTS, LINEAR, MAX_CHUNK, MAX_DEEP, MAX_MEMBERS,
                   MIN_CHUNK, SIX_DDF, TEN_LAYOUTS, RaidError, RaidImage,
                   clean_definition, member_paths)

MAGIC = 0xA92B4EFC
SECTOR = 512
BY_NUMBER = ("left-asymmetric", "right-asymmetric", "left-symmetric",
             "right-symmetric", "parity-first", "parity-last")
assert set(BY_NUMBER) == set(FIVE_LAYOUTS)
SIX_BY_NUMBER = dict(enumerate(BY_NUMBER[:4]))
SIX_BY_NUMBER.update(zip((8, 9, 10), SIX_DDF))
SIX_BY_NUMBER.update({5: "parity-last-6", 20: "parity-first-6"})
SIX_BY_NUMBER.update((16 + i, name + "-6")
                     for i, name in enumerate(BY_NUMBER[:4]))
SPARE, FAULTY, JOURNAL = "spare", "faulty", "journal"
RECOVERING, RESHAPING = 0x2, 0x4                # feature bits


class Member(object):
    """One member's superblock. `offset` and `length` are where its share of
    the set's data is, counted from the start of the member."""

    def __init__(self):
        self.version = self.uuid = None
        self.name = ""
        self.level = self.devices = self.role = None
        self.layout = self.zones = None
        self.chunk = 0
        self.offset = self.length = 0
        self.events = self.updated = 0
        self.recovered = None           # bytes, of a member being rebuilt
        self.reshaping = False
        self.at = 0                     # where it is written on the member

    @property
    def title(self):
        if self.level == -1:
            return "linear RAID"
        if self.level == -4:
            return "multipath"
        return "RAID %s" % self.level

    def describe(self):
        text = "%s set%s of %d" % (self.title, " " + self.name
                                   if self.name else "", self.devices)
        if self.level in (0, 4, 5, 6, 10) and self.chunk:
            text += ", %d KB chunks" % (self.chunk // 1024)
        if self.level in (5, 6, 10) and self.layout:
            text += ", " + self.layout
        return text


def superblock(source, offset=0, size=None):
    """The Member written on `size` bytes at `offset`, or None."""
    if size is None:
        size = source.size - offset
    sectors = size // SECTOR
    if sectors < 256:
        return None
    for at in (8, 0, (sectors - 16) & ~7):
        got = _one(source.read_at(offset + at * SECTOR, 4096), at, size)
        if got:
            got.at = at * SECTOR
            return got
    at = (sectors & ~127) - 128
    got = _ninety(source.read_at(offset + at * SECTOR, 4096), at)
    if got:
        got.at = at * SECTOR
    return got


def at_start(source):
    """Whether a member's superblock is where a member starts."""
    magic = struct.pack("<2I", MAGIC, 1)
    return magic in (source.read_at(0, 8), source.read_at(4096, 8))


def _one(d, at, size):
    if len(d) < 1024 or struct.unpack_from("<2I", d)[:2] != (MAGIC, 1):
        return None
    most, = struct.unpack_from("<I", d, 220)
    if most > (len(d) - 256) // 2 or \
            struct.unpack_from("<Q", d, 144)[0] != at:
        return None
    body = bytearray(d[:(256 + most * 2 + 3) & ~3])
    stored, = struct.unpack_from("<I", body, 216)
    body[216:220] = b"\0" * 4
    body[256 + most * 2:] = b"\0" * (len(body) - 256 - most * 2)
    if _sum(body, "<") != stored:
        return None
    m = Member()
    features, = struct.unpack_from("<I", d, 8)
    m.version = "1.%d" % {8: 2, 0: 1}.get(at, 0)
    m.uuid = d[16:32].hex()
    m.name = d[32:64].split(b"\0")[0].decode("utf-8", "replace")
    m.level, layout, used, chunk, m.devices = struct.unpack_from("<iIQ2I", d,
                                                                 72)
    m.chunk = chunk * SECTOR
    start, length = struct.unpack_from("<2Q", d, 128)
    m.offset = start * SECTOR
    # Mirrors and parity sets say how much of each member they use; the
    # others use all there is.
    m.length = min(used or length, length) * SECTOR
    if m.offset + m.length > size:
        m.length = max(0, size - m.offset)
    if m.level == 0 and m.chunk:
        m.length -= m.length % m.chunk
        m.zones = {1: "original", 2: "alternate"}.get(layout, "unsaid")
    elif m.level == -1 and m.chunk:
        m.length -= m.length % m.chunk      # rounded for a linear set
    else:
        m.layout = _layout(m.level, layout)
    if features & RECOVERING:
        m.recovered = struct.unpack_from("<Q", d, 152)[0] * SECTOR
    m.reshaping = bool(features & RESHAPING)
    m.updated = struct.unpack_from("<Q", d, 192)[0] & 0xFFFFFFFFFF
    m.events, = struct.unpack_from("<Q", d, 200)
    number, = struct.unpack_from("<I", d, 160)
    role = struct.unpack_from("<H", d, 256 + 2 * number)[0] \
        if number < most else 0xFFFF
    m.role = {0xFFFF: SPARE, 0xFFFE: FAULTY, 0xFFFD: JOURNAL}.get(role, role)
    return m


def _ninety(d, at):
    if len(d) < 4096:
        return None
    order = next((o for o in "<>" if struct.unpack_from(o + "2I", d) ==
                  (MAGIC, 0)), None)
    if order is None:
        return None
    w = struct.unpack(order + "1024I", d)
    body = bytearray(d)
    body[38 * 4:39 * 4] = b"\0" * 4
    if w[2] < 90 or _sum(body, order) != w[38]:
        return None
    m = Member()
    m.version = "0.90"
    m.uuid = "%08x%08x%08x%08x" % ((w[5],) + w[13:16])
    m.level = w[7] - (1 << 32) if w[7] >> 31 else w[7]
    m.devices = w[10]
    m.chunk = w[65]
    m.length = at * SECTOR
    if m.level in (1, 4, 5, 6, 10) and w[8]:
        m.length = min(m.length, w[8] * 1024)
    if m.level in (0, -1) and m.chunk:
        m.length -= m.length % m.chunk
        m.zones = "unsaid"
    m.layout = _layout(m.level, w[64])
    # Two halves, the low one first where the machine put it first.
    lo, hi = (w[39], w[40]) if order == "<" else (w[40], w[39])
    m.events = hi << 32 | lo
    m.updated = w[32]
    m.reshaping = w[2] > 90 and struct.unpack_from(
        order + "Q", d, 44 * 4)[0] not in (0, (1 << 64) - 1)
    slot, state = w[992 + 3], w[992 + 4]
    m.role = FAULTY if state & 1 else slot if state & 4 and \
        slot < m.devices else SPARE
    return m


def _layout(level, number):
    """A layout's name in engine/raid.py, or None for one it does not
    read."""
    if level == 5:
        return BY_NUMBER[number] if number < len(BY_NUMBER) else None
    if level == 6:
        return SIX_BY_NUMBER.get(number)
    if level == 10:
        near, far, rest = number & 0xFF, number >> 8 & 0xFF, number >> 16
        name = "near=%d" % near if far == 1 and not rest else \
            "%s=%d" % ("offset" if rest else "far", far) \
            if near == 1 and rest < 2 else None
        return name if name in TEN_LAYOUTS else None
    return None


def _sum(d, order):
    """md's checksum: the 32-bit words added up, the carry added in."""
    total = sum(struct.unpack("%s%dI" % (order, len(d) // 4), bytes(d)))
    return (total & 0xFFFFFFFF) + (total >> 32) & 0xFFFFFFFF


def look(paths, opener=None):
    """The sets the images at `paths` belong to, and what was not found."""
    from . import ctrlraid, ldm, lvm, together
    from .fs import btrfsdisks
    if opener is None:
        from .ewf import open_image as opener
    found, without = [], []
    for path in paths:
        short = path.replace("\\", "/").rsplit("/", 1)[-1]
        try:
            img = opener(path)
        except Exception as exc:
            # Not there, a folder, not an image: the reason is what is said.
            raise ValueError("%s could not be read: %s" % (
                short, getattr(exc, "message", None) or exc))
        try:
            mine = [(path,) + row for row in _members(img)]
        finally:
            getattr(img, "close", lambda: None)()
        if not mine:
            without.append(short)
        found += mine
    made = sets(found)
    controllers, controlled = ctrlraid.across(paths, opener)
    made += controllers
    # A set can be made of other sets: what the ones found hold is asked too.
    seen = 0
    for _ in range(MAX_DEEP - 1):
        inside = []
        for one in made[seen:]:
            if one["definition"]:
                inside += _within(one["definition"], opener)
        seen = len(made)
        made += sets(inside)
        if not inside:
            break
    groups, on = lvm.across(paths, [s["definition"] for s in made
                                    if s["definition"]], opener)
    windows, dynamic = ldm.across(paths, opener)
    spread, shared, incomplete = btrfsdisks.across(paths, opener)
    for one in groups:
        incomplete += one.pop("incomplete", [])
    known = [member_paths(s["definition"]) for s in groups + windows + spread
             + made if s["definition"]]
    locked, sealed = together.offer(paths, opener, known, incomplete)
    notes = ["%s holds no records of a RAID set, of LVM, of Windows "
             "dynamic disks or of a Btrfs volume over several disks." % short
             for short in without if short not in on | dynamic | shared | sealed | {
                 p.replace("\\", "/").rsplit("/", 1)[-1] for p in controlled}]
    return {"sets": groups + windows + spread + made + locked,
            "notes": notes}


def _members(img):
    """[(where it starts, size, Member)] of the members of sets on an image:
    partitions, volumes that no partition table entry covers, and the image
    as a whole."""
    from . import volume
    table = [p for p in volume.partitions(img)
             if p.get("allocated") is not False]
    lost = [p for p in volume.scan(img)["partitions"] if p.get("lost")]
    out = [(p["offset"], p["size"],
            superblock(img, p["offset"], p["size"])) for p in table + lost]
    out = [r for r in out if r[2] is not None]
    whole = superblock(img, 0, img.size)
    if whole and whole.at not in [at + m.at for at, _, m in out]:
        out.append((0, img.size, whole))
    return out


def _within(definition, opener):
    """The members of other sets that a set holds."""
    try:
        img = RaidImage(definition, opener)
    except (RaidError, ValueError):
        return []
    try:
        return [(definition,) + row for row in _members(img)]
    finally:
        img.close()


def _short(place):
    """A member's place in words: an image's name, or a set's."""
    if isinstance(place, dict):
        return "the set " + place["name"]
    return place.replace("\\", "/").rsplit("/", 1)[-1]


def sets(found):
    """The sets among `found`, [(path, or the definition of the set it is on,
    offset of the member in it, size, Member)], each {"title", "definition" (None if it cannot be read),
    "notes"}."""
    groups = {}
    for row in found:
        groups.setdefault((row[3].version[0], row[3].uuid), []).append(row)
    return [put_together(rows) for rows in groups.values()]


def put_together(rows):
    """What to say of one set, from its members, and its definition when it
    can be read."""
    newest = max(rows, key=lambda r: (r[3].events, r[3].updated))[3]
    notes = []
    out = {"title": newest.describe(), "definition": None, "notes": notes,
           "members": [{"path": path if isinstance(path, str) else None,
                        "offset": at, "role": m.role,
                        "events": m.events} for path, at, _, m in rows]}
    if getattr(newest, "refused", None):
        notes.append(newest.refused)
        return out
    if newest.level not in (-1, 0, 1, 4, 5, 6, 10):
        notes.append("Strata does not put together %s sets." % newest.title)
        return out
    if newest.reshaping:
        notes.append("The set was being given another shape, so part of it is "
                     "laid out one way and part the other. It is not read.")
        return out
    if newest.level in (5, 6, 10) and not newest.layout:
        notes.append("Strata does not read the layout of this set.")
        return out
    if not 1 <= newest.devices <= MAX_MEMBERS or \
            newest.level not in (-1, 1) and \
            not MIN_CHUNK <= newest.chunk <= MAX_CHUNK:
        notes.append("What the members say of the set does not add up.")
        return out
    slots = [None] * newest.devices
    old = {}
    for path, at, _, m in rows:
        name = "%s (at 0x%X)" % (_short(path), at)
        if not isinstance(m.role, int) or m.role >= newest.devices:
            notes.append("%s is a %s disk of the set and holds none of its "
                         "data." % (name, m.role if isinstance(m.role, str)
                                    else "spare"))
            continue
        # Linux itself takes a member one event behind the rest.
        if newest.level > 0 and m.events + 1 < newest.events:
            notes.append(
                "%s is out of date: it left the set before the others were "
                "last written (%d events against %d), so it is not used."
                % (name, m.events, newest.events))
            old[m.role] = name
            continue
        if m.recovered is not None and newest.level > 0 and \
                m.recovered < m.length:
            notes.append("%s was still being rebuilt, so it is not used."
                         % name)
            continue
        if slots[m.role] is not None:
            if slots[m.role][3].events != m.events or \
                    slots[m.role][0] != path:
                notes.append("%s and %s both say they are member %d. The "
                             "first is used." % (slots[m.role][4], name,
                                                 m.role + 1))
            continue
        slots[m.role] = (path, at, m.length, m, name)
    gone = [i + 1 for i, s in enumerate(slots) if s is None]
    if gone:
        notes.append("Member%s %s of the set %s not among these images%s." % (
            "s" if len(gone) > 1 else "", ", ".join(map(str, gone)),
            "are" if len(gone) > 1 else "is", " in a state to be used"
            if old else ""))
    spare = {-1: 0, 0: 0, 4: 1, 5: 1, 6: 2}
    if len(gone) > spare.get(newest.level, newest.devices - 1):
        notes.append("The set cannot be read without %s." % (
            "them" if len(gone) > 1 else "it"))
        return out
    on = [s[0] for s in slots if s]
    if any(p in on[:i] for i, p in enumerate(on)):
        notes.append("Two members are in one image, which Strata does not "
                     "put together.")
        return out
    if newest.devices < 2 or newest.level in (4, 5) and \
            newest.devices < 3:
        notes.append("A set of so few disks is read from the disk itself.")
        return out
    members = [{"path": None, "offset": 0} if s is None else
               {"path" if isinstance(s[0], str) else "set": s[0],
                "offset": s[1] + s[3].offset, "length": s[2]}
               for s in slots]
    d = {"name": (newest.name or "md-" + newest.uuid[:8])[:80],
         "level": LINEAR if newest.level == -1 else newest.level,
         "members": members}
    if newest.level not in (-1, 1):
        d["chunk"] = newest.chunk
    if newest.layout:
        d["layout"] = newest.layout
    if getattr(newest, "size", None):
        d["size"] = newest.size
    if gone and newest.level == 10:
        try:
            clean_definition(d)
        except ValueError as exc:
            notes.append(str(exc))
            return out
    if newest.level == 0 and len({s[2] for s in slots}) > 1:
        lengths = sorted({s[2] for s in slots})
        d["zones"] = newest.zones
        if newest.zones == "unsaid":
            d["zones"] = "original"
            if _zones_matter([s[2] for s in slots], newest.chunk):
                notes.append(
                    "The members differ in size, and which of two ways Linux "
                    "used to lay out the rest of the larger ones is not "
                    "written on them. The one used before Linux 3.14 is "
                    "taken; past %d bytes files may be wrong." % (
                        lengths[0] * newest.devices))
    out["definition"] = d
    return out


def _zones_matter(lengths, chunk):
    """Whether the two ways differ: where a later zone of several members
    does not start at a multiple of a row of it."""
    lengths = sorted(lengths)
    at = last = 0
    for i, n in enumerate(lengths):
        width = len(lengths) - i
        if n > last:
            if i and width > 1 and at // chunk % width:
                return True
            at += (n - last) * width
            last = n
    return False
