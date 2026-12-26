"""Disks from hardware and firmware RAID: what the controller wrote on them.

Two forms are read in full. DDF is the SNIA standard that many controllers use
(LSI and Dell PERC among them): each disk says at its end which sets it is in
and at which place. Intel's (Rapid Storage, "Matrix") says at the end of every
disk how all of them go together, but a disk is known there by the drive's
serial number, which an image seldom has. Where the size of the disks does not
tell them apart either, every order is tried, and the one in which the volumes
can be read is taken; the notes say so.

Other makers' records are recognised by the marks util-linux knows them by and
are said, not read."""

import itertools
import struct
import zlib

from . import mdraid

SECTOR = 512
INTEL = b"Intel Raid ISM Cfg Sig. "
DDF = 0xDE11DE11
MAX_ORDERS = 120                # five disks in any order
ENOUGH = 500                    # files looked at to tell orders apart

# How files of common kinds begin: (where, what). Files start all over a
# volume, so in a wrong order many do not begin as their names say.
_BEGIN = {}
for _names, _at, _what in (
        ("exe dll sys mui ocx scr cpl efi", 0, b"MZ"),
        ("zip docx xlsx pptx jar apk", 0, b"PK\3\4"),
        ("jpg jpeg", 0, b"\xff\xd8\xff"), ("png", 0, b"\x89PNG"),
        ("gif", 0, b"GIF8"), ("pdf", 0, b"%PDF"), ("gz tgz", 0, b"\x1f\x8b"),
        ("xz", 0, b"\xfd7zXZ"), ("so ko", 0, b"\x7fELF"),
        ("lnk", 0, b"L\0\0\0"), ("evtx", 0, b"ElfFile"),
        ("cab", 0, b"MSCF"), ("sqlite", 0, b"SQLite format 3"),
        ("mp4 mov m4a", 4, b"ftyp")):
    for _name in _names.split():
        _BEGIN[_name] = _at, _what

OTHERS = {"adaptec": "Adaptec", "jmicron": "JMicron", "lsi": "LSI MegaRAID "
          "(IDE)", "nvidia": "NVIDIA", "promise": "Promise FastTrak",
          "silicon": "Silicon Image", "via": "VIA"}
PROMISE = (63, 255, 256, 16, 399, 591, 675, 735, 911, 974, 991, 951, 3087)


class Volume(mdraid.Member):
    """One disk's part of one set that a controller made."""

    def __init__(self, maker):
        super(Volume, self).__init__()
        self.maker = maker
        self.refused = None             # why it is not put together
        self.kind = None                # what to call it then
        self.size = None                # of the whole set, where it is said

    @property
    def title(self):
        return "%s %s" % (self.maker, self.kind or
                          super(Volume, self).title)


    def describe(self):
        if not self.devices:
            return self.title
        return super(Volume, self).describe()


# -- Intel ---------------------------------------------------------------------

class Intel(object):
    """What Intel's firmware wrote on a disk: the same on each of a set."""

    def __init__(self, d, total):
        self.family, self.generation = struct.unpack_from("<2I", d, 40)
        self.first_family, = struct.unpack_from("<I", d, 64)
        self.total = total              # sectors of this disk
        n, volumes = d[56], d[57]
        self.disks = []
        for i in range(n):
            at = 216 + 48 * i
            serial = d[at:at + 16].rstrip(b"\0 ").decode("latin-1")
            lo, _, status, _, hi = struct.unpack_from("<5I", d, at + 16)
            self.disks.append((serial, lo | hi << 32, status))
        at = 216 + 48 * n
        self.volumes = []
        for _ in range(volumes):
            name = d[at:at + 16].rstrip(b"\0 ").decode("latin-1")
            lo, hi = struct.unpack_from("<2I", d, at + 16)
            moving, kind = d[at + 80 + 8], d[at + 80 + 9]
            maps = [self._map(d, at + 80 + 32)]
            end = at + 80 + 32 + 48 + 4 * len(maps[0][6])
            if moving:
                maps.append(self._map(d, end))
                end += 48 + 4 * len(maps[1][6])
            self.volumes.append((name, lo | hi << 32, moving and kind, maps))
            at = end

    @staticmethod
    def _map(d, at):
        start, _, _, strip, state, level, n, domains = struct.unpack_from(
            "<3IH4B", d, at)
        high, = struct.unpack_from("<I", d, at + 20)
        order = struct.unpack_from("<%dI" % n, d, at + 48)
        return (start | high << 32, strip, state, level, n, domains, order)

    def key(self):
        return "%08x" % (self.first_family or self.family)

    def member(self, number, disk):
        """The Volume of set `number` on the disk with an index, or None."""
        name, size, moving, maps = self.volumes[number]
        # While a disk is rebuilt the second map says which one it is.
        start, strip, _, level, n, _, order = maps[-1]
        slot = next((i for i, o in enumerate(order)
                     if o & 0xFFFFFF == disk), None)
        if slot is None:
            return None
        v = Volume("Intel")
        v.uuid = "%s-%d" % (self.key(), number)
        v.version, v.name = "Intel", name
        v.devices, v.role, v.events = n, slot, self.generation
        v.level = 10 if level == 1 and n > 2 else level
        data = {0: n, 1: 1, 5: n - 1, 10: n // 2}.get(v.level)
        if not data or level == 1 and n not in (2, 4):
            v.refused = "Strata does not read this kind of set."
            data = 1
        v.offset, v.length = start * SECTOR, size // data * SECTOR
        v.chunk = strip * SECTOR if v.level != 1 else 0
        if v.level != 1 and v.chunk:
            v.length -= v.length % v.chunk
        v.layout = {5: "left-asymmetric", 10: "near=2"}.get(v.level)
        v.zones = "original" if v.level == 0 else None
        v.reshaping = moving == 3
        if any(m[6][slot] >> 24 & 1 for m in maps if slot < len(m[6])):
            v.recovered = 0
        if self.disks[disk][2] & 4:
            v.role = mdraid.FAULTY
        return v


def intel(source):
    """Intel's record at the end of a disk, or None."""
    size = getattr(source, "bytes_per_sector", 512) or 512
    for sector in {size, 512, 4096}:
        at = source.size - 2 * sector
        if at < 0 or source.read_at(at, len(INTEL)) != INTEL:
            continue
        d = source.read_at(at, sector)
        length, = struct.unpack_from("<I", d, 36)
        if not 216 <= length <= 1 << 20 or length & 3:
            continue
        more = -(-length // sector) - 1
        if more:
            d += source.read_at(at - more * sector, more * sector)
        d = d[:length]
        words = struct.unpack("<%dI" % (len(d) // 4), d)
        if len(d) < length or \
                sum(words) - words[8] & 0xFFFFFFFF != words[8]:
            continue
        try:
            return Intel(d, source.size // SECTOR)
        except (struct.error, IndexError):
            continue
    return None


# -- DDF -----------------------------------------------------------------------

def _sound(d):
    """Whether the checksum of a DDF record holds; it counts itself as ones.
    Linux starts the CRC-32 from zero and does not invert it; the usual form
    is taken too."""
    if len(d) < 512:
        return False
    blank = d[:4] + b"\xFF" * 4 + d[8:]
    return struct.unpack_from(">I", d, 4)[0] in (
        zlib.crc32(blank, 0xFFFFFFFF) ^ 0xFFFFFFFF, zlib.crc32(blank))


def _ddf_header(source):
    last = source.size // SECTOR * SECTOR - SECTOR
    anchor = source.read_at(last, SECTOR)
    if len(anchor) < SECTOR or struct.unpack_from(">I", anchor)[0] != DDF \
            or not _sound(anchor):
        return None
    found = []
    for kind, at in enumerate(struct.unpack_from(">2Q", anchor, 96), 1):
        if at * SECTOR >= source.size:
            continue
        d = source.read_at(at * SECTOR, SECTOR)
        if len(d) == SECTOR and struct.unpack_from(">I", d)[0] == DDF and \
                _sound(d) and d[8:40] == anchor[8:40] and d[112] == kind:
            sequence, = struct.unpack_from(">I", d, 40)
            # One that was being written when the power went is open.
            found.append(((not d[48], sequence, -kind), at, d))
    if not found:
        return None
    return max(found)[1:]


def _level(kind, how, disks, linux):
    """(level, layout) of a DDF set, or None for one Strata does not read."""
    if kind == 0 and how == 0:
        return 0, None
    if kind == 1:
        return 1, None
    if kind == 4:
        return (4, None) if how else (5, "parity-first")
    if kind == 5 and how in (0, 2, 3):
        return 5, {0: "right-asymmetric", 2: "left-asymmetric",
                   3: "left-symmetric"}[how]
    if kind == 6 and how in (1, 2, 3):
        return 6, {1: "ddf-zero-restart", 2: "ddf-N-restart",
                   3: "ddf-N-continue"}[how]
    if kind == 0x11 and how in (0, 1):
        # What Linux writes as "offset" it lays out as "far".
        return 10, "near=2" if not how else "far=2" if linux else "offset=2"
    if kind == 0x1F:
        return -1, None
    return None


NAMES = {0: "RAID 0", 1: "RAID 1", 3: "RAID 3", 4: "RAID 4", 5: "RAID 5",
         6: "RAID 6", 0x0F: "JBOD", 0x11: "RAID 1E", 0x15: "RAID 5E",
         0x1F: "linear", 0x25: "RAID 5EE"}


def ddf(source):
    """[Volume] of the DDF sets a disk is in; None when it has no DDF
    records."""
    got = _ddf_header(source)
    if got is None:
        return None
    base, head = got
    sequence, = struct.unpack_from(">I", head, 40)
    _, _, _, size, most = struct.unpack_from(">5H", head, 128)
    places = struct.unpack_from(">10I", head, 192)

    def part(n):
        at, length = places[2 * n:2 * n + 2]
        if at == 0xFFFFFFFF or length > 1 << 15:
            return b""
        return source.read_at((base + at) * SECTOR, length * SECTOR)

    disks, volumes, configs, own = part(1), part(2), part(3), part(4)[:512]
    if not _sound(own) or struct.unpack_from(">I", own)[0] != 0x33333333:
        return []
    mine, = struct.unpack_from(">I", own, 32)
    # What this disk says of the others, by their numbers.
    states = {}
    if _sound(disks) and disks[:4] == b"\x22" * 4:
        for at in range(64, len(disks) - 63, 64):
            number, _, state = struct.unpack_from(">I2H", disks, at + 24)
            if disks[at:at + 24] != b"\xFF" * 24:
                states[number] = state
    names = {}
    if _sound(volumes) and volumes[:4] == b"\xDD" * 4:
        for at in range(64, len(volumes) - 63, 64):
            names[volumes[at:at + 24]] = volumes[at + 48:at + 64].rstrip(
                b"\0\xFF ").decode("latin-1")
    out = []
    size = max(size, 1) * SECTOR
    for at in range(0, len(configs) - size + 1, size):
        d = configs[at:at + size]
        if d[:4] != b"\xEE" * 4 or not _sound(d) or \
                len(d) < 512 + 12 * most:
            continue
        guid = d[8:32]
        n, shift, kind, how, spans, span, above = struct.unpack_from(
            ">H6B", d, 64)
        blocks, whole = struct.unpack_from(">2Q", d, 72)
        # Places that are not used can stand between those that are.
        used = [i for i in range(most) if struct.unpack_from(
            ">I", d, 512 + 4 * i)[0] != 0xFFFFFFFF]
        numbers = [struct.unpack_from(">I", d, 512 + 4 * i)[0] for i in used]
        if mine not in numbers:
            continue
        slot = numbers.index(mine)
        v = Volume("DDF")
        v.uuid = guid.hex()
        v.version, v.name = "DDF", names.get(guid, "")
        v.devices, v.role, v.events = n, slot, sequence
        v.offset = struct.unpack_from(
            ">Q", d, 512 + 4 * most + 8 * used[slot])[0] * SECTOR
        v.length = blocks * SECTOR
        got = _level(kind, how, n, guid.startswith(b"Linux-MD"))
        if got and spans > 1:
            # Mirrors with the data striped over them.
            got = (10, "near=%d" % n) if kind == 1 and above in (0, 3) \
                and n in (2, 3) else None
            v.devices, v.role = n * spans, slot + span * n
        if got is None or shift > 20 and got[0] not in (1, -1):
            v.kind = NAMES.get(kind, "RAID (kind 0x%02X)" % kind) + (
                " in %d spans" % spans if spans > 1 else "")
            v.refused = "Strata does not read this kind of set."
            v.chunk = SECTOR << shift if shift <= 20 else 0
        else:
            v.level, v.layout = got
            v.zones = "original" if v.level == 0 else None
            v.chunk = SECTOR << shift if v.level not in (1, -1) else 0
            if v.chunk:
                v.length -= v.length % v.chunk
            v.size = whole * SECTOR
        v.number, v.states = mine, states
        out.append(v)
    return out


def _judge(rows):
    """Of the disks of one DDF set, leave out those that the newest record
    says have failed or are being rebuilt."""
    newest = max(rows, key=lambda r: r[3].events)[3]
    for row in rows:
        m = row[3]
        state = newest.states.get(m.number, 1)
        if state & 2:
            m.role = mdraid.FAULTY
        elif state & 4:
            m.recovered = 0


# -- the rest --------------------------------------------------------------------

def other(source):
    """Which other maker's RAID a disk has the mark of, or None."""
    size = source.size // SECTOR
    if size < 0x200:
        return None
    last = source.read_at((size - 1) * SECTOR, SECTOR)
    if len(last) < SECTOR:
        return None
    if last[:4] == b"\x37\xFC\x4D\x1E" and b"DPTM" in last:
        return "adaptec"
    if last[:2] == b"JM" and last[48] <= 5 and \
            sum(struct.unpack("<64H", last[:128])) & 0xFFFF in (0, 1):
        return "jmicron"
    if last[:6] == b"$XIDE$":
        return "lsi"
    if last[96:100] == b"\0\0\0\x2F" and last[278] < 8 and \
            -sum(struct.unpack("<159H", last[:318])) & 0xFFFF == \
            struct.unpack_from("<H", last, 318)[0]:
        return "silicon"
    if last[:2] == b"\x55\xAA" and last[2] <= 2 and any(last[3:50]) and \
            sum(last[:50]) & 0xFF == last[50]:
        return "via"
    d = source.read_at((size - 2) * SECTOR, 120)
    if d[:8] == b"NVIDIA  " and struct.unpack_from("<I", d, 8)[0] == 30 and \
            not sum(struct.unpack("<30I", d)) & 0xFFFFFFFF:
        return "nvidia"
    for n in PROMISE:
        if size > n and source.read_at((size - n) * SECTOR, 24) == \
                b"Promise Technology, Inc.":
            return "promise"
    return None


def note(source):
    """What to say of a disk whose image is opened by itself, or None."""
    try:
        i = intel(source)
        sets = None if i else ddf(source)
    except (struct.error, IndexError):
        return None
    if i:
        what = ["%s set %s of %d disks" % (
            v.title, v.name, v.devices) for v in filter(None, (
                next((i.member(n, d) for d in range(len(i.disks))
                      if i.member(n, d)), None)
                for n in range(len(i.volumes))))]
        mirror = [m[3][-1][3] == 1 and m[3][-1][4] == 2 for m in i.volumes]
        maker = "an Intel RAID controller"
    elif sets is not None:
        what = ["%s set %s of %d disks" % (v.title, v.name, v.devices)
                for v in sets]
        mirror = [v.level == 1 for v in sets]
        maker = "a RAID controller (DDF)"
    else:
        maker = other(source)
        if maker is None:
            return None
        return ("This disk holds the records of a RAID that a controller of "
                "%s made. Strata does not read them. If the disk is one of "
                "several, what is shown here can be a part of the set only: "
                "assemble it from the images of all its disks." % OTHERS[
                    maker])
    if not what:
        return ("This disk holds the records of %s, which name no set that it "
                "is in." % maker)
    text = "This disk holds the records of %s: %s." % (maker, "; ".join(what))
    if all(mirror):
        return text + (" Each disk of a mirror holds all of it, so it can be "
                       "read here.")
    return text + (" Only a part of it is on this disk, and what is shown "
                   "here is not to be relied on. Choose \"Assemble RAID set\" "
                   "and \"Read from the disks\" with the images of all its "
                   "disks.")


# -- putting sets together --------------------------------------------------------

def across(paths, opener):
    """(sets, paths they are from) of controllers' sets among the images."""
    disks, rows, on = [], [], set()
    for path in paths:
        img = opener(path)
        try:
            try:
                i = intel(img)
                volumes = None if i else ddf(img)
                maker = None if i or volumes is not None else other(img)
            except (struct.error, IndexError):
                continue
            if i:
                disks.append((path, img.size, i, _serial(img)))
                on.add(path)
            elif volumes is not None:
                rows += [(path, 0, img.size, v) for v in volumes]
                on.add(path)
            elif maker:
                on.add(path)
                rows.append((path, 0, img.size, _unread(path, maker)))
        finally:
            getattr(img, "close", lambda: None)()
    groups = {}
    for row in rows:
        groups.setdefault(row[3].uuid, []).append(row)
    for group in groups.values():
        if hasattr(group[0][3], "states"):
            _judge(group)
    out = [mdraid.put_together(g) for g in groups.values()]
    families = {}
    for disk in disks:
        families.setdefault(disk[2].key(), []).append(disk)
    for group in families.values():
        out += _intel_sets(group, opener)
    return out, on


def _unread(path, maker):
    v = Volume(OTHERS[maker])
    v.uuid, v.kind, v.devices = "%s-%s" % (maker, path), "RAID", 0
    v.role = None
    v.refused = ("Strata does not read the records of this maker. The set can "
                 "be assembled by hand, if its level, chunk size and order of "
                 "disks are known.")
    return v


def _serial(img):
    """The serial number of the drive, where the image says it."""
    try:
        said = (img.info() or {}).get("acquisition") or {}
    except Exception:
        return ""
    for k, v in said.items():
        if "serial" in str(k).lower() and v:
            return "".join(str(v).split())
    return ""


def _known(group, newest):
    """{number in `group`: index of the disk} of those that can be told by
    serial number, or by a size no other has."""
    out = {}
    for n, (_, size, i, serial) in enumerate(group):
        fits = [k for k, d in enumerate(newest.disks)
                if serial and d[0] and serial.endswith(d[0])] or \
               [k for k, d in enumerate(newest.disks) if d[1] == i.total]
        if len(fits) == 1:
            out[n] = fits[0]
    # Two images cannot be the same disk.
    return {n: k for n, k in out.items()
            if list(out.values()).count(k) == 1}


def _intel_sets(group, opener):
    newest = max((d[2] for d in group), key=lambda i: i.generation)
    known = _known(group, newest)
    unknown = [n for n in range(len(group)) if n not in known]
    free = [k for k in range(len(newest.disks)) if k not in known.values()]

    def made(places):
        out = []
        for number in range(len(newest.volumes)):
            rows = []
            for n, (path, size, i, _) in enumerate(group):
                if n not in places:
                    continue
                m = newest.member(number, places[n])
                if m is not None:
                    m.events = i.generation
                    rows.append((path, 0, size, m))
            if rows:
                out.append(mdraid.put_together(rows))
        return out

    if not unknown:
        return made(known)
    anyhow = dict(known)
    anyhow.update(zip(unknown, free))
    orders = list(itertools.islice(
        itertools.permutations(free, len(unknown)), MAX_ORDERS + 1)) \
        if len(unknown) <= len(free) else []
    if not orders or len(orders) > MAX_ORDERS:
        out = made(anyhow)
        for s in out:
            s["definition"] = None
            s["notes"] = ["The disks are known there by the serial numbers of "
                          "the drives, which these images do not have, and "
                          "there are too many to try every order."]
        return out
    seen, tried = set(), []
    for order in orders:
        places = dict(known)
        places.update(zip(unknown, order))
        sets = made(places)
        order_key = tuple(_order(s["definition"]) for s in sets)
        if not any(order_key) or order_key in seen:
            continue                    # nothing to read, or read the same
        seen.add(order_key)
        tried.append((sum(_readable(s["definition"], opener) for s in sets),
                      len(tried), sets))
    if not tried:
        return made(anyhow)
    if len(tried) == 1:
        return tried[0][2]
    tried.sort(key=lambda t: (-t[0], t[1]))
    best, second = tried[0], tried[1]
    if best[0] and best[0] > second[0]:
        for s in best[2]:
            s["notes"].append(
                "These images do not say which disk of the set each is: the "
                "controller knows the disks by the serial numbers of the "
                "drives. Of the %d orders tried, this is the one in which the "
                "most files can be listed and begin as their names say. Check "
                "that files open as they should." % len(tried))
        return best[2]
    for s in best[2]:
        s["definition"] = None
        s["notes"].append(
            "The disks are known there by the serial numbers of the drives, "
            "which these images do not have, and no order of them could be "
            "told from the others by what the volumes hold. Assemble the set "
            "by hand, in the order the drives had.")
    return best[2]


def _opened(definition, opener):
    from .raid import RaidError, RaidImage
    try:
        return RaidImage(definition, opener)
    except (RaidError, ValueError, OSError):
        return None


def _order(definition):
    """What of the order of the disks matters to what is read: two disks that
    hold the same can stand in for each other. Told from the layout alone, not
    from the content, which in two orders can be the same in many places and
    differ in others."""
    if not definition:
        return None
    disks = [m.get("path") or "" for m in definition["members"]]
    if definition["level"] == 1:
        return tuple(sorted(disks))
    if definition["level"] == 10 and definition["layout"] == "near=2" \
            and len(disks) % 2 == 0:
        return tuple(tuple(sorted(disks[n:n + 2]))
                     for n in range(0, len(disks), 2))
    return tuple(disks)


def _readable(definition, opener):
    """How many files and folders of the set's volumes can be listed, up to a
    limit in each, and how many of the files begin as their names say."""
    from . import nodes, volume
    from .fs.ntfs import open_fs
    img = _opened(definition, opener) if definition else None
    if img is None:
        return 0
    total = 0
    try:
        layout = volume.scan(img)
        for p in layout["partitions"]:
            if not p.get("detected") or p.get("allocated") is False:
                continue
            good = begun = 0
            try:
                fs = open_fs(volume.region(img, layout, p))
                queue, looked = [fs.root_node], 0
                while queue and looked < ENOUGH:
                    for e in fs.listdir(queue.pop(0)):
                        looked += 1
                        if e["name"] in (".", "..") or e.get("deleted"):
                            continue
                        good += 1
                        if e.get("is_dir"):
                            queue.append(nodes.node_of(e))
                            continue
                        at, what = _BEGIN.get(
                            e["name"].rpartition(".")[2].lower(), (0, b""))
                        if what and fs.read_range(e, at, len(what)) == what:
                            begun += 1
            except Exception:
                pass            # what an order that is wrong leads to
            total += min(good, ENOUGH) + min(begun, ENOUGH)
        return total
    except Exception:
        return total
    finally:
        img.close()
