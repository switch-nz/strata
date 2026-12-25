"""A ZFS pool on one device: its labels, blocks, objects and name tables,
read from the layout in OpenZFS's own headers (include/sys/vdev_impl.h,
uberblock_impl.h, spa.h, dnode.h, zap_impl.h, zap_leaf.h, space_map.h).

Everything is found from an uberblock, through block pointers that carry the
checksum of what they point to. Every block read here is checked against it,
and another copy is tried when it does not match, so what is returned is what
ZFS wrote or an error."""

import bisect
import collections
import hashlib
import itertools
import struct
import sys
import threading
import zlib
from array import array

from ..snappy import lz4_block_decompress
from ..zstd import zstd_decompress
from .zfskeys import is_encrypted

LABEL = 256 << 10               # there are two at the start, two at the end
START = 4 << 20                 # where addresses in the pool count from
UBERBLOCK = 0x00BAB10C
# The first value of a label: ZFS itself writes its version, FreeBSD's makefs,
# which makes the disks FreeBSD publishes, the number of the last change.
CONFIG_MARKS = (struct.pack(">I", 7) + b"version\0",
                struct.pack(">I", 3) + b"txg\0")
SECTOR = 512
MAX_INDIRECT = 1 << 20
CACHE_BYTES = 64 << 20
MAX_NAMES = 5000000             # in one table

OFF, LZJB, EMPTY, ZLE, LZ4, ZSTD = 2, 3, 4, 14, 15, 16
COMPRESSION = {LZJB: "LZJB", ZLE: "ZLE", LZ4: "LZ4", ZSTD: "Zstandard"}
COMPRESSION.update({n: "gzip" for n in range(5, 14)})
CHECKSUM = {2: "none", 6: "fletcher2", 7: "fletcher4", 8: "SHA-256",
            9: "zilog2", 10: "none", 11: "SHA-512/256", 12: "Skein",
            13: "Edon-R", 14: "BLAKE3"}
STRONG = (8, 11, 12, 13, 14)            # every part of them is as good
SELF_CHECKED = 0x0210DA7AB10C7A11       # ends a block with its own checksum
MASK = (1 << 64) - 1

# What a pool may use that changes how it is read, and is read here.
READ_FEATURES = {
    "org.illumos:lz4_compress", "org.zfsonlinux:large_dnode",
    "org.zfsonlinux:zstd_compress", "org.freebsd:zstd_compress",
    "com.delphix:embedded_data", "com.delphix:hole_birth",
    "com.delphix:extensible_dataset", "org.open-zfs:large_blocks",
    "org.illumos:sha512", "org.illumos:skein", "org.illumos:edonr",
    "org.openzfs:blake3", "com.datto:encryption",
    "com.delphix:head_errlog", "com.klarasystems:vdev_zaps_v2",
    "com.fudosecurity:block_cloning", "com.joyent:multi_vdev_crash_dump",
    "com.klarasystems:large_microzap", "com.delphix:redacted_datasets",
    "com.delphix:bookmark_written", "com.klarasystems:fast_dedup",
    "com.truenas:block_cloning_endian", "org.zfsonlinux:longname",
    "com.klarasystems:dynamic_gang_header",
    "org.openzfs:raidz_expansion", "org.openzfs:draid"}


class Unreadable(ValueError):
    """A block none of whose copies could be read."""


# --- the label's list of names and values --------------------------------------

def nvlist(raw, at=4, depth=0):
    """(names and values, where it ends) of an XDR nvlist. `raw` starts with
    the four bytes that say how it is written."""
    if depth > 16 or at + 8 > len(raw):
        raise ValueError("A ZFS list of values is damaged.")
    out, at = {}, at + 8

    def text(p):
        n, = struct.unpack_from(">I", raw, p)
        if p + 4 + n > len(raw):
            raise ValueError("A ZFS list of values is damaged.")
        return bytes(raw[p + 4:p + 4 + n]), p + 4 + (n + 3 & ~3)

    try:
        while True:
            size, _ = struct.unpack_from(">II", raw, at)
            if not size:
                return out, at + 8
            end = at + size
            if size < 20 or end > len(raw):
                raise ValueError("A ZFS list of values is damaged.")
            name, p = text(at + 8)
            kind, count = struct.unpack_from(">II", raw, p)
            p += 8
            value = None
            if kind == 1:
                value = True
            elif kind == 21:
                value = bool(struct.unpack_from(">I", raw, p)[0])
            elif kind in (2, 3, 4, 5, 6, 22, 23):
                value, = struct.unpack_from(">i", raw, p)
            elif kind in (7, 18):
                value, = struct.unpack_from(">q", raw, p)
            elif kind == 8:
                value, = struct.unpack_from(">Q", raw, p)
            elif kind == 9:
                value = text(p)[0].decode("utf-8", "replace")
            elif kind == 10:
                if p + count > end:
                    raise ValueError("A ZFS list of values is damaged.")
                value = bytes(raw[p:p + count])
            elif kind == 16:
                if count * 8 > end - p:
                    raise ValueError("A ZFS list of values is damaged.")
                value = list(struct.unpack_from(">%dQ" % count, raw, p + 4))
            elif kind == 19:
                value, _ = nvlist(raw, p, depth + 1)
            elif kind == 20:
                value = []
                for _ in range(min(count, 4096)):
                    one, p = nvlist(raw, p, depth + 1)
                    value.append(one)
            out[name.decode("utf-8", "replace")] = value
            at = end
    except struct.error:
        raise ValueError("A ZFS list of values is damaged.")


# --- compression ----------------------------------------------------------------

def lzjb(data, size):
    out, at = bytearray(), 0
    try:
        while len(out) < size:
            mask = data[at]
            at += 1
            for bit in range(8):
                if len(out) >= size:
                    break
                if mask >> bit & 1:
                    n = (data[at] >> 2) + 3
                    far = (data[at] << 8 | data[at + 1]) & 0x3FF
                    at += 2
                    if not far or far > len(out):
                        raise ValueError("LZJB copies from before the start.")
                    start = len(out) - far
                    piece = out[start:start + n]
                    out += (piece * (n // len(piece) + 1))[:n]
                else:
                    out.append(data[at])
                    at += 1
    except IndexError:
        raise ValueError("LZJB content ends too early.")
    return bytes(out[:size])


def zle(data, size):
    out, at = [], 0
    done = 0
    while at < len(data) and done < size:
        n = data[at] + 1
        at += 1
        if n <= 64:
            out.append(data[at:at + n])
            at += n
        else:
            n -= 64
            out.append(bytes(n))
        done += n
    return b"".join(out)[:size]


def unpack(kind, data, size):
    """The `size` bytes that were compressed into `data`."""
    if kind == OFF:
        return data[:size]
    if kind == LZJB:
        out = lzjb(data, size)
    elif 5 <= kind <= 13:
        out = zlib.decompressobj().decompress(data, size)
    elif kind == ZLE:
        out = zle(data, size)
    elif kind in (LZ4, ZSTD):
        n = int.from_bytes(data[:4], "big")
        head = 4 if kind == LZ4 else 8
        if n + head > len(data):
            raise ValueError("compressed content is longer than its block")
        body = data[head:head + n]
        # ZFS leaves the four bytes that start a Zstandard frame out.
        out = lz4_block_decompress(body, size) if kind == LZ4 else \
            zstd_decompress(b"\x28\xB5\x2F\xFD" + body, size)
    else:
        raise ValueError("compression method %d is not known" % kind)
    if len(out) != size:
        raise ValueError("it unpacks to %d bytes, not %d" % (len(out), size))
    return bytes(out)


# --- checksums --------------------------------------------------------------------

def _words(data, code, big):
    words = array(code)
    words.frombytes(data[:len(data) // words.itemsize * words.itemsize])
    if big != (sys.byteorder == "big"):
        words.byteswap()
    return words


def fletcher4(data, big=False, start=(0, 0, 0, 0)):
    words = _words(data, "I", big)
    out, row = [], words
    for s in start:
        row = list(itertools.accumulate(row, initial=s))
        out.append(row[-1] & MASK)
        del row[0]
    return tuple(out)


def fletcher2(data, big=False):
    words = _words(data, "Q", big)
    out = []
    for lane in (words[::2], words[1::2]):
        sums = list(itertools.accumulate(lane))
        out.append(((sums[-1] if sums else 0) & MASK, sum(sums) & MASK))
    return out[0][0], out[1][0], out[0][1], out[1][1]


def checksum(kind, data, big=False):
    """The checksum of a block, or None for a kind that is not checked."""
    if kind == 7:
        return fletcher4(data, big)
    if kind == 6:
        return fletcher2(data, big)
    if kind == 8:
        return struct.unpack(">4Q", hashlib.sha256(data).digest())
    if kind == 11:
        try:
            h = hashlib.new("sha512_256", data)
        except ValueError:
            return None
        return struct.unpack("<4Q", h.digest())
    return None


def self_checked(raw, verifier):
    """Whether a block that ends with its own checksum is whole."""
    if len(raw) < 40 or struct.unpack_from("<Q", raw, len(raw) - 40)[0] != \
            SELF_CHECKED:
        return False
    body = raw[:-32] + struct.pack("<4Q", *verifier)
    return struct.unpack(">4Q", hashlib.sha256(body).digest()) == \
        struct.unpack("<4Q", raw[-32:])


# --- blocks -------------------------------------------------------------------------

class Pointer(object):
    __slots__ = ("raw", "hole", "embedded", "lsize", "psize", "compress",
                 "checksum", "level", "kind", "encrypted", "big", "birth",
                 "places", "sum", "redacted", "written", "key")

    def __init__(self, raw, key=None):
        w = struct.unpack("<16Q", raw)
        p = w[6]
        self.raw = raw
        self.key = key                  # of the dataset it is of
        self.big = not p >> 63
        self.encrypted = bool(p >> 61 & 1)
        self.level, self.kind = p >> 56 & 0x1F, p >> 48 & 0xFF
        self.compress = p >> 32 & 0x7F
        self.embedded = bool(p >> 39 & 1)
        self.birth = w[10]
        self.written = w[9] or w[10]    # when these bytes were
        self.places = []
        self.redacted = False
        self.checksum, self.sum = p >> 40 & 0xFF, w[12:16]
        if self.embedded:
            self.redacted = self.checksum == 2
            self.lsize = (p & 0x1FFFFFF) + 1
            self.psize = (p >> 25 & 0x7F) + 1
            self.hole = False
            return
        self.lsize = ((p & 0xFFFF) + 1) * SECTOR
        self.psize = ((p >> 16 & 0xFFFF) + 1) * SECTOR
        self.hole = not (w[0] or w[1])
        # In an encrypted dataset something else is where the third is.
        for n in (0, 2) if self.encrypted else (0, 2, 4):
            if w[n] or w[n + 1]:
                # device, address, space, whether it is in pieces
                self.places.append((
                    w[n] >> 32 & 0xFFFFFF, (w[n + 1] & (1 << 63) - 1) * SECTOR,
                    (w[n] & 0xFFFFFF) * SECTOR, bool(w[n + 1] >> 63)))

    def payload(self):
        """What is kept in the pointer itself."""
        r = self.raw
        return (r[:48] + r[56:80] + r[88:128])[:self.psize]


HOLE = Pointer(bytes(128))


class Dnode(object):
    """An object: its blocks, and a little data (the "bonus") beside them."""

    def __init__(self, raw, key=None):
        (self.kind, self.shift, self.levels, n, self.bonus_kind, _, _,
         self.flags, sectors, bonus, extra) = struct.unpack_from(
            "<8BHHB", raw)
        self.last, self.used = struct.unpack_from("<QQ", raw, 16)
        if not self.flags & 1:
            self.used *= SECTOR
        if not self.kind or not 1 <= n <= 3 or not 1 <= self.levels <= 8 or \
                not 9 <= self.shift <= 20 or not sectors or \
                len(raw) < (extra + 1) * 512:
            raise ValueError("A ZFS object is damaged.")
        self.size = (extra + 1) * 512
        self.block = sectors * SECTOR
        self.pointers = [Pointer(raw[64 + i * 128:192 + i * 128], key)
                         for i in range(n)]
        end = self.size - (128 if self.flags & 4 else 0)
        at = 64 + n * 128
        self.bonus = bytes(raw[at:min(at + bonus, end)])
        self.spill = Pointer(raw[end:end + 128], key) \
            if self.flags & 4 else None


class ObjectSet(object):
    def __init__(self, raw, key=None):
        if len(raw) < 1024:
            raise ValueError("A ZFS object set is damaged.")
        self.meta, self.key = Dnode(raw[:512], key), key
        self.kind, = struct.unpack_from("<Q", raw, 704)
        self.log = Pointer(raw[528:656])
        self.log.key, self.log_away = key, False
        self.log_claimed, self.log_done = struct.unpack_from("<QQ", raw, 512)
        self.log_blocks, self.log_flags, self.log_records = \
            struct.unpack_from("<3Q", raw, 656)


class Pool(object):
    def __init__(self, source):
        self.source = source
        self.disks = _disks(source)     # when there are several devices
        self.damaged = 0
        self._cache, self._lock = collections.OrderedDict(), threading.Lock()
        self._cached = 0
        self._last = (None, b"")
        self.unchecked = set()          # checksums there is no code for
        labels = labels_of(source)
        if not labels:
            raise ValueError("No ZFS label in this volume.")
        self.config = max(labels, key=lambda c: c[1].get("txg") or 0)[1]
        c = self.config
        self.name = c.get("name") or ""
        self.guid = c.get("pool_guid") or 0
        self.state = c.get("state")
        tree = c.get("vdev_tree")
        if not isinstance(tree, dict) or "name" not in c:
            raise ValueError("This device is a spare or a cache of a ZFS "
                             "pool, and holds no files.")
        self.layout = str(tree.get("type"))
        self.vdev, self.vdevs = tree.get("id") or 0, c.get("vdev_children", 1)
        if tree.get("is_log") and self.disks is None:
            raise ValueError("This device holds only the log of the ZFS pool "
                             "%s." % self.name)
        self.homes = {self.vdev: START} if self.disks is None else \
            {n: g.base for n, g in self.disks.groups.items() if g.readable}
        if self.layout in ("raidz", "draid") and self.disks is None:
            kids = tree.get("children")
            raise ValueError(
                "This is one of %d devices of a ZFS pool in %s (%s). Its "
                "files are spread over all of them. Open them together, as a "
                "ZFS pool in Assemble RAID set." % (
                    len(kids) if isinstance(kids, list) else 0,
                    "dRAID" if self.layout == "draid" else "RAID-Z",
                    self.name))
        self.ashift = tree.get("ashift") or 9
        if not 9 <= self.ashift <= 16:
            raise ValueError("The ZFS label's sizes do not agree.")
        self.sector = 1 << self.ashift
        self.device = self._device(tree)
        found, wrong = self._uberblocks([at for at, _ in labels])
        if not found:
            raise ValueError(
                "This ZFS pool was written by a computer with the other byte "
                "order, which Strata does not read." if wrong else
                "The ZFS pool has no whole uberblock.")
        self.newest = found[0][1][2]
        why = None
        self.states = []                # [(transaction, time, pointer)]
        for _, ub in found:
            self.txg, self.version = ub[2], ub[1]
            self.when = ub[4]
            try:
                self.mos = self.object_set(Pointer(ub[5]))
                self.directory = self.names(self.mos, 1)
                if "root_dataset" in self.directory:
                    break
            except ValueError as exc:
                why = why or exc
        else:
            raise ValueError("The ZFS pool's own objects cannot be read%s"
                             % (": %s" % why if why else
                                "." + self._elsewhere()))
        # The states before this one, the newest first. The space of what has
        # changed since may have been used again.
        self.states = [(ub[2], ub[4], Pointer(ub[5])) for _, ub in found
                       if ub[2] < self.txg]
        self.features = self._features()

    def _elsewhere(self):
        if self.disks is not None:
            return " Not all of the pool's devices are here." \
                if len(self.homes) < self.vdevs else ""
        return (" The pool is spread over %d devices or groups of them, and "
                "this is one." % self.vdevs) if self.vdevs > 1 else ""

    def size(self):
        """The space the pool has on what is here."""
        if self.disks is None:
            return self.config["vdev_tree"].get("asize") or 0
        return sum(g.size for g in self.disks.groups.values() if g.readable)

    def spaces(self):
        """[(start, end, group of devices or None)] of that space."""
        if self.disks is None:
            return [(START, START + self.size(), None)]
        return [(g.base, g.base + g.size, g) for g in
                self.disks.groups.values() if g.readable]

    def _device(self, tree):
        """What the label says of the device it is on."""
        mine, queue = self.config.get("guid"), [tree]
        while queue:
            v = queue.pop()
            if v.get("guid") == mine and not v.get("children"):
                return v
            queue += [k for k in v.get("children") or ()
                      if isinstance(k, dict)]
        return {}

    # --- labels -----------------------------------------------------------------

    def _uberblocks(self, labels):
        """[(age, fields)], the newest first, and whether any are of the
        other byte order."""
        step = 1 << min(max(self.ashift, 10), 13)
        out, wrong = {}, False
        for at in labels:
            ring = self.source.read_at(at + (128 << 10), 128 << 10)
            for n in range(0, len(ring) - step + 1, step):
                raw = ring[n:n + step]
                magic, version, txg, guids, when = struct.unpack_from(
                    "<5Q", raw)
                if magic != UBERBLOCK:
                    wrong = wrong or raw[:8] == UBERBLOCK.to_bytes(8, "big")
                    continue
                if self_checked(raw, (at + (128 << 10) + n, 0, 0, 0)):
                    out[txg, when] = (magic, version, txg, guids, when,
                                      raw[40:168])
        return sorted(((k, v) for k, v in out.items()), reverse=True), wrong

    def _features(self):
        """Names of the features that change how the pool is read and are in
        use, and which of them are not known here."""
        try:
            table = self.names(self.mos, self.directory["features_for_read"])
        except (KeyError, ValueError):
            return [], []
        used = sorted(n for n, v in table.items() if v)
        return used, [n for n in used if n not in READ_FEATURES]

    # --- blocks -----------------------------------------------------------------

    def _parts(self, bp, depth=0):
        """[(device, address, pointer)] of each copy that is here. There is
        one, or several when a block was written in pieces."""
        out = []
        for vdev, at, _, gang in bp.places:
            if vdev not in self.homes:
                continue
            if not gang:
                out.append([(vdev, at, bp)])
                continue
            # In pieces: a block with pointers to them.
            head = next((h for h in self._forms(vdev, at, SECTOR, bp)
                         if len(h) == SECTOR and struct.unpack_from(
                             "<Q", h, SECTOR - 40)[0] == SELF_CHECKED), None)
            if head is None or depth > 6:
                continue
            parts = []
            for n in range(3):
                p = Pointer(head[n * 128:n * 128 + 128])
                if p.hole or p.embedded:
                    continue
                copies = self._parts(p, depth + 1)
                if not copies:
                    parts = []
                    break
                parts += copies[0]
            if parts and sum(p.psize for _, _, p in parts) == bp.psize:
                out.append(parts)
        return out

    def _forms(self, vdev, at, size, bp):
        """The bytes at an address, and then as they would be if some of the
        devices they are on were wrong."""
        if self.disks is None:
            return [self.source.read_at(START + at, size)]
        return self.disks.groups[vdev].forms(at, size, bp.written)

    def pieces(self, bp):
        """[(place on the device, length)] of each copy that is here."""
        out = []
        for parts in self._parts(bp):
            runs = []
            for vdev, at, p in parts:
                runs += [(START + at, p.psize)] if self.disks is None else \
                    self.disks.groups[vdev].where(at, p.psize, p.written)
            out.append(runs)
        return out

    def forms(self, bp):
        """A block as it is on disk, in every way it can be read."""
        for parts in self._parts(bp):
            if len(parts) == 1:
                (vdev, at, _), = parts
                for raw in self._forms(vdev, at, bp.psize, bp):
                    yield raw
                continue
            raw = []
            for vdev, at, p in parts:       # each has its own checksum
                first = None
                for one in self._forms(vdev, at, p.psize, p):
                    first = one if first is None else first
                    if checksum(p.checksum, one, p.big) in (None, p.sum):
                        first = one
                        break
                raw.append(first or b"")
            yield b"".join(raw)

    def packed(self, bp):
        """A block as it is on disk, from the first copy that is whole."""
        why = "its place is on another device." + self._elsewhere()
        for raw in self.forms(bp):
            if len(raw) < bp.psize:
                why = "it lies past the end of the volume"
                continue
            if bp.checksum in (3, 4, 5, 9):
                return raw
            want, is_ = checksum(bp.checksum, raw, bp.big), bp.sum
            if want is not None and bp.encrypted and bp.kind != 11:
                # Half of it is the signature made with the key instead.
                if bp.checksum not in STRONG:
                    want = want[0] ^ want[2], want[1] ^ want[3]
                want, is_ = tuple(want[:2]), tuple(is_[:2])
            if want is None and bp.checksum not in (2, 10):
                self.unchecked.add(CHECKSUM.get(bp.checksum, "unknown"))
            if want is None or want == is_:
                return raw
            why = "it does not match its checksum"
        self.damaged += 1
        raise Unreadable("A ZFS block cannot be read: %s" % why)

    def data(self, bp):
        """A block's content."""
        if bp.hole:
            return bytes(bp.lsize)
        if bp.redacted:
            raise Unreadable("This part of the content was left out when the "
                             "dataset was copied (a redacted copy).")
        locked = bp.encrypted and not bp.level and is_encrypted(bp.kind)
        if locked and bp.key is None:
            raise Unreadable("This ZFS block is encrypted.")
        raw = bp.payload() if bp.embedded else self.packed(bp)
        if locked and not bp.embedded:
            raw = bp.key.decrypt(bp, raw)
        try:
            return unpack(bp.compress, raw, bp.lsize)
        except (ValueError, zlib.error) as exc:
            self.damaged += 1
            raise Unreadable("A ZFS block cannot be unpacked: %s" % exc)

    def meta(self, bp):
        """The same, for blocks with the pool's own records."""
        if bp.hole or bp.embedded:
            return self.data(bp)
        if bp.big:
            raise Unreadable("A ZFS block was written by a computer with the "
                             "other byte order, which Strata does not read.")
        key = bp.raw
        with self._lock:
            got = self._cache.get(key)
            if got is not None:
                self._cache.move_to_end(key)
                return got
        got = self.data(bp)
        with self._lock:
            if key not in self._cache:
                self._cache[key] = got
                self._cached += len(got)
            while self._cached > CACHE_BYTES:
                self._cached -= len(self._cache.popitem(last=False)[1])
        return got

    # --- objects ----------------------------------------------------------------

    def pointer(self, dn, number, lowest=0):
        """The pointer to one block of an object, or with `lowest` to the
        block of pointers of that level that it is under."""
        bits = dn.shift - 7
        top = (dn.levels - 1) * bits
        if number < 0 or number >> top >= len(dn.pointers):
            return HOLE
        bp = dn.pointers[number >> top]
        for level in range(dn.levels - 1, lowest, -1):
            if bp.hole:
                return HOLE
            bp = self._below(bp, level, dn, number >> (level - 1) * bits &
                             (1 << bits) - 1)
        return bp

    def _below(self, bp, level, dn, slot):
        if bp.level != level or bp.lsize > MAX_INDIRECT:
            raise Unreadable("A ZFS object's list of blocks is damaged.")
        raw = self.meta(bp)
        return Pointer(raw[slot * 128:slot * 128 + 128], bp.key) \
            if slot * 128 + 128 <= len(raw) else HOLE

    def blocks(self, dn, end=None):
        """(number, pointer) of each block that is not a hole, in order."""
        bits = dn.shift - 7
        limit = dn.last + 1 if end is None else min(dn.last + 1, end)

        def under(bp, level, first):
            if bp.hole or first >= limit:
                return
            if not level:
                yield first, bp
                return
            for slot in range(1 << bits):
                at = first + (slot << (level - 1) * bits)
                if at >= limit:
                    return
                for x in under(self._below(bp, level, dn, slot), level - 1,
                               at):
                    yield x
        for n, bp in enumerate(dn.pointers):
            for x in under(bp, dn.levels - 1, n << (dn.levels - 1) * bits):
                yield x

    def changed(self, dn, now, seen):
        """(number, content) of each block of an object that is neither in
        `now`, a later form of it, nor in `seen`, which grows. Blocks that
        cannot be read are left out."""
        bits = dn.shift - 7
        queue = [(bp, dn.levels - 1, n << (dn.levels - 1) * bits)
                 for n, bp in enumerate(dn.pointers)]
        while queue:
            bp, level, first = queue.pop()
            if bp.hole or bp.raw in seen or first > dn.last:
                continue
            seen.add(bp.raw)
            try:
                if now is not None and now.shift == dn.shift and \
                        level < now.levels and \
                        self.pointer(now, first, level).raw == bp.raw:
                    continue
                if not level:
                    yield first, self.meta(bp)
                    continue
                if bp.level != level or bp.lsize > MAX_INDIRECT:
                    continue
                raw = self.meta(bp)
            except ValueError:
                continue
            for slot in range(min(1 << bits, len(raw) // 128)):
                part = raw[slot * 128:slot * 128 + 128]
                if any(part):
                    queue.append((Pointer(part, bp.key), level - 1, first + (
                        slot << (level - 1) * bits)))

    def read(self, dn, off, length, get=None):
        """Bytes of an object. Holes are zeros."""
        get = get or self.meta
        out, end = [], off + length
        while off < end:
            n, skip = divmod(off, dn.block)
            take = min(end - off, dn.block - skip)
            bp = self.pointer(dn, n)
            out.append(bytes(take) if bp.hole else
                       get(bp)[skip:skip + take].ljust(take, b"\0"))
            off += take
        return b"".join(out)

    def content(self, dn, off, length):
        """The same for a file, of which only the last block is kept."""
        def get(bp):
            if self._last[0] != bp.raw:
                self._last = bp.raw, self.data(bp)
            return self._last[1]
        return self.read(dn, off, length, get)

    def object_set(self, bp, key=None):
        if bp.hole:
            raise ValueError("A ZFS object set is missing.")
        return ObjectSet(self.meta(bp), key)

    def object(self, os_, number):
        """An object's dnode, or None when there is none of the number."""
        if number <= 0 or number >= 1 << 48:
            return None
        if hasattr(os_, "slot"):        # single blocks found in free space
            raw = os_.slot(number, 1)
            if len(raw) < 512 or not raw[0] or not raw[1]:
                return None
            return Dnode(os_.slot(number, 1 + min(raw[12], 31)))
        raw = self.read(os_.meta, number * 512, 512)
        if not raw[0] or not raw[1]:
            return None
        if raw[12]:
            raw += self.read(os_.meta, number * 512 + 512,
                             min(raw[12], 31) * 512)
        return Dnode(raw, os_.key)

    # --- tables of names ----------------------------------------------------------

    def table(self, os_, number):
        """(name, value) of each entry. A value is a number, or a list when
        there are several."""
        dn = self.object(os_, number)
        if dn is None:
            raise ValueError("A ZFS table of names is missing.")
        head = self.read(dn, 0, dn.block)
        kind, = struct.unpack_from("<Q", head)
        if kind == 1 << 63 | 3:
            for at in range(64, len(head) - 63, 64):
                if head[at + 14]:
                    yield (head[at + 14:at + 64].split(b"\0")[0],
                           struct.unpack_from("<Q", head, at)[0])
        elif kind == 1 << 63 | 1:
            for n in self._leaves(dn, head):
                for x in self._leaf(self.read(dn, n * dn.block, dn.block)):
                    yield x
        else:
            raise ValueError("A ZFS table of names is damaged.")

    def _leaves(self, dn, head):
        first, count, shift = struct.unpack_from("<QQQ", head, 16)
        if struct.unpack_from("<Q", head, 8)[0] != 0x2F52AB2AB or shift > 40:
            raise ValueError("A ZFS table of names is damaged.")
        if count:
            if count > dn.last or first > dn.last:
                raise ValueError("A ZFS table of names is damaged.")
            raw = self.read(dn, first * dn.block, count * dn.block)
        else:
            raw = head[len(head) // 2:]
        n = min(1 << shift, len(raw) // 8)
        return sorted({x for x in struct.unpack_from("<%dQ" % n, raw)
                       if 0 < x <= dn.last})

    @staticmethod
    def _leaf(raw):
        kind, = struct.unpack_from("<Q", raw)
        if kind != 1 << 63 or \
                struct.unpack_from("<I", raw, 24)[0] != 0x2AB1EAF:
            raise ValueError("A ZFS table of names is damaged.")
        start = 48 + len(raw) // 16
        chunks = (len(raw) - start) // 24

        def array_(at, size):
            out = []
            while size > 0 and at < chunks:
                p = start + at * 24
                if raw[p] != 251:
                    break
                out.append(raw[p + 1:p + 1 + min(21, size)])
                size -= 21
                at, = struct.unpack_from("<H", raw, p + 22)
            return b"".join(out)

        for i in range(chunks):
            p = start + i * 24
            if raw[p] != 252:
                continue
            width, _, name, n, value, count = struct.unpack_from(
                "<BHHHHH", raw, p + 1)
            if width not in (1, 2, 4, 8):
                continue
            name = array_(name, min(n, 1024)).rstrip(b"\0")
            got = array_(value, min(count * width, len(raw)))
            if width == 1:
                yield name, got
                continue
            got = struct.unpack(">%d%s" % (len(got) // width, {
                2: "H", 4: "I", 8: "Q"}[width]),
                got[:len(got) // width * width])
            yield name, got[0] if count == 1 and got else list(got)

    def names(self, os_, number):
        out = {}
        for name, value in self.table(os_, number):
            out[name.decode("utf-8", "replace")] = value
            if len(out) > MAX_NAMES:
                break
        return out

    # --- space --------------------------------------------------------------------

    def _space_map(self, number):
        """(kind, start, length, device), in the order written.
        `kind` is 0 for space taken and 1 for space given back."""
        dn = self.object(self.mos, number)
        if dn is None or len(dn.bonus) < 16:
            return
        length, = struct.unpack_from("<Q", dn.bonus, 8)
        length = min(length, (dn.last + 1) * dn.block)
        for at in range(0, length, dn.block):
            words = iter(_words(self.read(dn, at, min(
                dn.block, length - at)), "Q", False))
            for w in words:
                if w >> 62 == 3:
                    x = next(words, 0)
                    yield (x >> 63, x & (1 << 63) - 1,
                           (w >> 24 & (1 << 36) - 1) + 1, w & 0xFFFFFF)
                elif w >> 63 == 0:
                    yield (w >> 15 & 1, w >> 16 & (1 << 47) - 1,
                           (w & 0x7FFF) + 1, None)

    def allocated(self):
        """[(start, end)] on the device of all space in use, from the pool's
        own record of it, or None when that cannot be read."""
        try:
            return self._allocated()
        except (ValueError, KeyError, TypeError, struct.error):
            return None

    def _allocated(self):
        dn = self.object(self.mos, self.directory["config"])
        size, = struct.unpack_from("<Q", dn.bonus)
        config = nvlist(self.read(dn, 0, min(size, 64 << 20)))[0]
        out = []
        for vdev, base in sorted(self.homes.items()):
            got = self._used(next(v for v in config["vdev_tree"]["children"]
                                  if v.get("id") == vdev), vdev, base)
            if got is None:
                return None
            out += got
        return out

    def _used(self, me, home, base):
        """The same for one group of devices, `me` in the pool's own list."""
        shift, number = me["metaslab_shift"], me["metaslab_array"]
        count = me["asize"] >> shift
        if not 20 <= shift < 60 or count > 1 << 20:
            return None
        maps = _words(self.read(self.object(self.mos, number), 0, count * 8),
                      "Q", False)
        ashift = me.get("ashift") or self.ashift
        per = shift - ashift
        # Changes since a map was last written are in logs for all maps.
        logs, flushed = [], None
        zap = self.directory.get("com.delphix:log_spacemap_zap")
        if zap:
            logs = sorted((int(txg, 16), n) for txg, n in
                          self.names(self.mos, zap).items())
            own = self.names(self.mos, me["com.delphix:vdev_zap_top"]).get(
                "com.delphix:ms_unflushed_phys_txgs")
            if own:
                flushed = _words(self.read(
                    self.object(self.mos, own), 0, count * 8), "Q", False)
        late = {}
        for txg, n in logs:
            for kind, at, run, vdev in self._space_map(n):
                # A log counts in 512 bytes, whatever the device's sectors.
                at, run = at >> ashift - 9, run >> ashift - 9
                slab = at >> per
                if vdev == home and slab < count and (
                        flushed is None or txg >= flushed[slab]):
                    late.setdefault(slab, []).append((kind, at, run))
        out = []
        draid = self.disks and self.disks.groups[home].draid
        for slab in range(count):
            first, spans = slab << per, Spans()
            if draid:           # each starts at a whole row of a dRAID
                first = -(-first // draid.width) * draid.width
            for kind, at, run, vdev in (
                    self._space_map(maps[slab]) if maps[slab] else ()):
                (spans.cut if kind else spans.add)(first + at, run)
            for kind, at, run in late.get(slab, ()):
                (spans.cut if kind else spans.add)(at, run)
            out += [(base + (a << ashift), base + (b << ashift))
                    for a, b in spans.rows()]
        return out


class Spans(object):
    """A set of ranges that is added to and cut from."""

    def __init__(self):
        self.starts, self.ends = [], []

    def _find(self, at):
        return bisect.bisect_left(self.ends, at)

    def add(self, at, n):
        end, i = at + n, self._find(at)
        j = i
        while j < len(self.starts) and self.starts[j] <= end:
            j += 1
        if j > i:
            at, end = min(at, self.starts[i]), max(end, self.ends[j - 1])
        self.starts[i:j], self.ends[i:j] = [at], [end]

    def cut(self, at, n):
        end, i = at + n, self._find(at + 1)
        j = i
        starts, ends = [], []
        while j < len(self.starts) and self.starts[j] < end:
            if self.starts[j] < at:
                starts.append(self.starts[j])
                ends.append(at)
            if self.ends[j] > end:
                starts.append(end)
                ends.append(self.ends[j])
            j += 1
        self.starts[i:j], self.ends[i:j] = starts, ends

    def rows(self):
        return list(zip(self.starts, self.ends))


def has_config(raw):
    """Whether a label's list of values starts here."""
    return raw[:1] == b"\x01" and raw[20:32].startswith(CONFIG_MARKS)


def labels_of(source):
    """[(place, content)] of the labels of a device that can be read."""
    end = getattr(source, "size", 0) // LABEL * LABEL
    out = []
    for at in (0, LABEL, end - 2 * LABEL, end - LABEL):
        if at < 0 or any(at == a for a, _ in out):
            continue
        raw = source.read_at(at + (16 << 10), 112 << 10)
        if not has_config(raw):
            continue
        try:
            out.append((at, nvlist(raw)[0]))
        except ValueError:
            pass
    return out


def _disks(source):
    """The devices behind a source that is a whole pool, or None."""
    while source is not None:
        got = getattr(source, "zfs_disks", None)
        if got is not None:
            return got
        if getattr(source, "offset", 0):
            return None
        source = getattr(source, "source", None)
    return None


def label_of(source):
    """What the newest label of a device says, or None."""
    labels = labels_of(source)
    return max(labels, key=lambda c: c[1].get("txg") or 0)[1] \
        if labels else None


def on_top(source, offset=0):
    """Whether there is a pool here that is newer than the file system whose
    first sectors are still in front of it, as ZFS leaves the first 8 KB as
    they were. A later format of most kinds writes over the first label, so
    that is whole only when the pool is the newer one."""
    first = offset + (16 << 10)
    if not has_config(source.read_at(first, 32)) or not self_checked(
            source.read_at(first, 112 << 10), (16 << 10, 0, 0, 0)):
        return False
    boot = source.read_at(offset, 512)
    if boot[3:11] == b"NTFS    ":
        # Windows can leave the label, but NTFS says when it was made.
        made = _ntfs_made(source, offset, boot)
        ring = source.read_at(offset + (128 << 10), 128 << 10)
        used = max((struct.unpack_from("<Q", ring, n + 32)[0]
                    for n in range(0, len(ring) - 40, 1024)
                    if ring[n:n + 8] == UBERBLOCK.to_bytes(8, "little")),
                   default=0)
        return made is None or made < used
    if boot[3:11] in (b"EXFAT   ", b"-FVE-FS-") or boot[32:36] == b"NXSB" \
            or source.read_at(offset + 1024, 2) in (b"H+", b"HX", b"BD"):
        return False                    # these can leave it as well
    if boot[82:90] == b"FAT32   ":
        # So can a FAT32 with its tables further in, as Windows makes it.
        size, reserved = struct.unpack_from("<H", boot, 11)[0], \
            struct.unpack_from("<H", boot, 14)[0]
        if size * reserved >= 128 << 10 and source.read_at(
                offset + size * reserved + 1, 2) == b"\xff\xff":
            return False
    return True


def _ntfs_made(source, offset, boot):
    """When an NTFS volume was made, in seconds as ZFS counts them, or None
    if its file table is not there."""
    size, per = struct.unpack_from("<HB", boot, 11)
    if per > 128:
        per = 1 << 256 - per
    raw = source.read_at(offset + size * per * struct.unpack_from(
        "<Q", boot, 48)[0], 1024)
    if raw[:4] != b"FILE" or len(raw) < 1024:
        return None
    at, = struct.unpack_from("<H", raw, 20)
    if at > 512 or struct.unpack_from("<I", raw, at)[0] != 0x10:
        return None
    at += struct.unpack_from("<H", raw, at + 20)[0]
    if at > 1000:
        return None
    return struct.unpack_from("<Q", raw, at)[0] // 10000000 - 11644473600


def detect(source, offset=0):
    """Whether a ZFS label starts here, or its second copy is in place."""
    for at in (0, LABEL):
        raw = source.read_at(offset + at + (16 << 10), 32)
        if has_config(raw):
            return True
    return False
