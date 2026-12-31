"""Btrfs on one device or several, read from the layout in the kernel's
include/uapi/linux/btrfs_tree.h.

Everything is in trees of (object, type, offset) keys, at addresses of the
volume's own that the chunk tree turns into places on the devices (which
btrfsdisks.py puts one after another). Each subvolume and each snapshot is a tree with its own inode numbers, so a file
is a tree and an inode, packed here into one node number.

Nothing is changed in place: a new copy of a tree block is written elsewhere
and the old one stays until its space is used again. Those old blocks are
where deleted files are found, with names, times and extents. An inode
number is never given out twice in a subvolume, so what an old block says of
one is about that file and no other."""

import base64
import bisect
import collections
import datetime
import hashlib
import stat as statmod
import struct
import zlib

from ..lzo import lzo1x_decompress
from ..vhdx import crc32c
from ..zstd import zstd_decompress
from .btrfslog import Replay
from . import reused
from .damage import MOST, Damage, no_record
from .streams import UnsupportedStream
from .xxhash import xxh64

SUPER = 0x10000
MAGIC = b"_BHRfS_M"
FS_TREE, FIRST_FREE, LAST_FREE = 5, 256, (1 << 64) - 256
EXTENT_TREE, TREE_LOG = 2, (1 << 64) - 6
SUM_TREE, SUMS, SUM_ITEM = 7, (1 << 64) - 10, 128
INODE_ITEM, INODE_REF, INODE_EXTREF, XATTR_ITEM = 1, 12, 13, 24
DIR_ITEM, DIR_INDEX, EXTENT_DATA = 84, 96, 108
ROOT_ITEM, ROOT_REF, EXTENT_ITEM, CHUNK_ITEM = 132, 156, 168, 228
DATA, METADATA = 1, 4
STRIPE = 1 << 16                # of every striped chunk
RAID10, RAID5, RAID6 = 0x40, 0x80, 0x100
STRIPED = {8: "RAID0", 0x40: "RAID10", 0x80: "RAID5", 0x100: "RAID6"}
PROFILES = {0: "single", 0x10: "RAID1", 0x20: "DUP", 0x200: "RAID1C3",
            0x400: "RAID1C4"}
PROFILES.update(STRIPED)
METADATA_UUID, EXTENT_TREE_V2, STRIPE_TREE = 0x400, 0x2000, 0x4000
FEATURES = ((0x8, "lzo"), (0x10, "zstd"), (0x4, "mixed block groups"),
            (0x40, "extended refs"), (0x80, "RAID5/6"),
            (0x200, "no holes"), (0x800, "RAID1C3/4"), (0x1000, "zoned"))
PACKED = {1: "zlib", 2: "lzo", 3: "zstd"}
MAX_PACKED = 1 << 20            # no writer makes one of over 128 KB
XATTR_VALUE_CAP = 4096
CACHED_BLOCKS = 1024
# Old tree blocks are looked for in this much of the metadata, and this much
# of what they say is kept.
GONE_READ = 2 << 30
GONE_KEEP = 256 << 20

# A node is an inode number with the subvolume's above it. It has to stay
# exact as a number in the web page, so both have a limit.
INODE_BITS, NODE_BITS = 34, 53

TYPES = {1: "file", 2: "dir", 3: "chardev", 4: "blockdev", 5: "fifo",
         6: "socket", 7: "symlink"}
OF_MODE = {0x8000: "file", 0x4000: "dir", 0x2000: "chardev",
           0x6000: "blockdev", 0x1000: "fifo", 0xC000: "socket",
           0xA000: "symlink"}
EPOCH = datetime.datetime(1970, 1, 1)
KEY = struct.Struct("<QBQ")
ITEM = struct.Struct("<QBQII")
CHILD = struct.Struct("<QBQQQ")


def _rebuild(source, around, length, without=None):
    """What a device that is missing or damaged held of a row, from the rest
    of the row, or None. `around` is (the places of its data and then its
    parity, which of the data is wanted, how many are data). `without` is one
    that is here and not to be trusted."""
    from ..raid import _EXP, _over, _times
    places, want, wide = around
    got = []
    for i, place in enumerate(places):
        raw = source.read_at(place, length) \
            if place is not None and i not in (want, without) else b""
        got.append(int.from_bytes(raw, "big") if len(raw) == length else None)
    lost = [i for i in range(wide) if got[i] is None]
    p, q = got[wide], got[wide + 1] if len(got) > wide + 1 else None
    if len(lost) > 2 or p is None and q is None or \
            len(lost) == 2 and (p is None or q is None):
        return None

    def by(number, factor):
        return int.from_bytes(number.to_bytes(length, "big").translate(
            _times(factor)), "big")

    here = [i for i in range(wide) if got[i] is not None]
    if p is not None:
        for i in here:
            p ^= got[i]
        if len(lost) == 1:
            return p.to_bytes(length, "big")
    for i in here:
        q ^= by(got[i], _EXP[i])
    if len(lost) == 2:
        # Dx + Dy = p, and gx Dx + gy Dy = q.
        other = lost[0] if lost[1] == want else lost[1]
        q ^= by(p, _EXP[other])
        return by(q, _over(1, _EXP[want] ^ _EXP[other])).to_bytes(
            length, "big")
    return by(q, _over(1, _EXP[want])).to_bytes(length, "big")


def _iso(sec, nsec):
    if not 0 <= nsec < 1000000000:
        nsec = 0
    try:
        return (EPOCH + datetime.timedelta(
            seconds=sec, microseconds=nsec // 1000)).isoformat() + "Z"
    except OverflowError:
        return None


def _is_subvolume(tree):
    return tree == FS_TREE or FIRST_FREE <= tree <= LAST_FREE


def _refs(kind, offset, data):
    """[(folder, place in it, name)] in an inode's list of its names."""
    out, at = [], 0
    while True:
        if kind == INODE_REF:
            if at + 10 > len(data):
                return out
            parent, (index, n) = offset, struct.unpack_from("<QH", data, at)
            at += 10
        else:
            if at + 18 > len(data):
                return out
            parent, index, n = struct.unpack_from("<QQH", data, at)
            at += 18
        if not n or at + n > len(data):
            return out
        out.append((parent, index, bytes(data[at:at + n])))
        at += n


def _names(data):
    """[(object, type, name, value, file type)] of a folder or attribute
    item. Names whose hashes are equal share one."""
    out, at = [], 0
    while at + 30 <= len(data):
        num, kind, _, _, size, n, ftype = struct.unpack_from(
            "<QBQQHHB", data, at)
        at += 30
        if not n or at + n + size > len(data):
            break
        out.append((num, kind, bytes(data[at:at + n]),
                    bytes(data[at + n:at + n + size]), ftype))
        at += n + size
    return out


UNREAD = ("Where this file's content from offset %d is cannot be told: a block of "
          "the volume's records that says so cannot be read.")
WRONG_SUM = ("The checksum the volume keeps of a part of a file's content does not "
             "match it in any copy there is: what is read there may not be what "
             "was written.")
OTHER_COPY = ("The first copy of a part of a file's content does not match the "
              "checksum the volume keeps of it. Another copy that does was read "
              "instead, so the content is right, and is not what is at the "
              "place given for it.")
BAD_BLOCK = ("A block of the volume's records is damaged in every copy there "
             "is: files, folders or parts of them are missing here.")


class Extent(object):
    """A piece of a file: `length` bytes at `at`. Its content is on disk at
    `disk`, or `inline`; `skip` is where in the unpacked extent it starts."""
    __slots__ = ("at", "length", "packed", "encoded", "unwritten", "disk",
                 "disk_length", "skip", "whole", "inline", "generation",
                 "gone")

    def __init__(self, at, raw):
        (self.generation, self.whole, self.packed, encrypted, other,
         kind) = struct.unpack_from("<QQBBHB", raw)
        self.at, self.encoded = at, bool(encrypted or other)
        self.unwritten = kind == 2
        self.inline = None
        self.disk = self.disk_length = self.skip = 0
        if kind == 0:
            self.inline = bytes(raw[21:])
            self.length = self.whole
        else:
            self.disk, self.disk_length, self.skip, self.length = \
                struct.unpack_from("<QQQQ", raw, 21)


class Inode(object):
    def __init__(self, tree, num, raw, gone=False):
        self.tree, self.num, self.gone = tree, num, gone
        (self.generation, self.transid, self.size, self.nbytes, _, self.links,
         self.uid, self.gid, self.mode, self.rdev, self.flags) = \
            struct.unpack_from("<QQQQQIIIIQQ", raw)
        self.atime, self.ctime, self.mtime, self.otime = (
            _iso(*struct.unpack_from("<qI", raw, at))
            for at in (112, 124, 136, 148))
        self.kind = OF_MODE.get(self.mode & 0xF000, "")
        self.is_dir = self.kind == "dir"
        self.unread = []        # blocks with more about it that are damaged


class Block(object):
    __slots__ = ("level", "keys", "raw", "places", "owner", "generation")


class Gone(object):
    """What old tree blocks say of files that are no longer there."""

    def __init__(self):
        self.inodes = {}        # (tree, inode) -> (generation, item)
        self.items = {}         # (tree, inode) -> {(type, offset): same}
        self.refs = {}          # (tree, inode) -> (generation, [names])
        self.named = {}         # (tree, inode) -> the same, from folders
        self.folders = {}       # (tree, inode) -> [(name, object, type, key)]
        self.kept = 0
        self.whole = True


class BtrfsFS(object):
    name = "Btrfs"

    def __init__(self, source):
        self.source = self.disk = source
        sb = self._superblock()
        (self.generation, self.root, self.chunk_root, self.log_root) = \
            struct.unpack_from("<QQQQ", sb, 72)
        (self.total_bytes, self.used_bytes) = struct.unpack_from(
            "<QQ", sb, 112)
        self.devices, self.sector, self.node_size = struct.unpack_from(
            "<QII", sb, 136)
        packed, = struct.unpack_from("<I", sb, 160)
        self.incompat, self.csum_type, levels = struct.unpack_from(
            "<QHH", sb, 188)
        self.uuid = sb[32:48].hex()
        self.fsid = sb[571:587] if self.incompat & METADATA_UUID \
            else sb[32:48]
        self.devid, = struct.unpack_from("<Q", sb, 201)
        # Where each device starts in what is read, and the ones that were
        # left out when the volume was last written.
        self.at = dict(getattr(source, "devices", None) or {self.devid: 0})
        self.stale = frozenset(getattr(source, "stale", ()))
        self.label = sb[299:555].split(b"\0")[0].decode("utf-8", "replace")
        for n in (self.sector, self.node_size):
            if n & n - 1 or not 512 <= n <= 65536:
                raise ValueError("The Btrfs superblock's sizes do not agree.")
        if self.sector > self.node_size or packed > 2048:
            raise ValueError("The Btrfs superblock's sizes do not agree.")
        if self.incompat & EXTENT_TREE_V2:
            raise ValueError("This Btrfs volume uses an experimental layout "
                             "(extent tree v2), which Strata does not read.")
        if self.incompat & STRIPE_TREE:
            raise ValueError("This Btrfs volume keeps the places of its "
                             "stripes in a tree of their own (raid stripe "
                             "tree), which Strata does not read.")
        self.damaged, self.damage = 0, Damage()
        self._cache = collections.OrderedDict()
        self._last = (None, b"")
        self._wrong = {}                # address of a sector -> what of it
        self._gone = None
        self._chunks = {}
        at, end = 811, 811 + packed
        while at + 17 + 48 <= end:
            _, kind, logical = KEY.unpack_from(sb, at)
            n = self._add_chunk(logical, sb[at + 17:end]) \
                if kind == CHUNK_ITEM else 0
            if not n:
                break
            at += 17 + n
        self._starts = sorted(self._chunks)
        for key, data in self._items((self.chunk_root, None, sb[199]),
                                     (0, 0, 0), None):
            if key[1] == CHUNK_ITEM:
                self._add_chunk(key[2], data)
        self._starts = sorted(self._chunks)
        self.trees = {}
        self.tree_root = self.root, self.generation, sb[198]
        for key, data in self._items(self.tree_root, (0, 0, 0), None):
            # An item left with no references is a subvolume that is being
            # deleted.
            if key[1] == ROOT_ITEM and len(data) >= 239 and \
                    struct.unpack_from("<I", data, 216)[0]:
                gen, _, at = struct.unpack_from("<QQQ", data, 160)
                self.trees[key[0]] = at, gen, data[238], data
        if FS_TREE not in self.trees:
            raise ValueError("The Btrfs volume's tree of trees cannot be "
                             "read." + self._elsewhere())
        self.changed, self._gone_in_log = {}, []
        self.replayed = self._replay(sb[200]) if self.log_root else None
        self.root_node = self._node(FS_TREE, FIRST_FREE)
        if self._live(FS_TREE, FIRST_FREE) is None:
            raise ValueError("The Btrfs volume's top folder cannot be read."
                             + self._elsewhere())

    def _elsewhere(self):
        if self.devices < 2:
            return ""
        if len(self.at) < 2:
            return (" The volume is spread over %d devices, and this is one "
                    "of them." % self.devices)
        return (" The volume is spread over %d devices, and %d of them are "
                "here." % (self.devices, len(self.at)))

    def _superblock(self):
        """The first good copy. The others are the same when the volume was
        written out."""
        best = None
        for at in (SUPER, 64 << 20, 256 << 30):
            sb = self.source.read_at(at, 4096)
            if len(sb) == 4096 and sb[64:72] == MAGIC and \
                    struct.unpack_from("<Q", sb, 48)[0] == at:
                self.csum_type, = struct.unpack_from("<H", sb, 196)
                if self._sum_ok(sb):
                    return sb
                best = best or sb
        if best is None:
            raise ValueError("No Btrfs superblock in this volume.")
        return best

    def _sum_ok(self, raw):
        want = self._sum(raw[32:])
        return want is None or raw[:len(want)] == want

    def _sum(self, body):
        """The checksum of some bytes, as the volume writes it, or None for a
        kind that is not known."""
        if self.csum_type == 0:
            return struct.pack("<I", crc32c(body))
        if self.csum_type == 1:
            return struct.pack("<Q", xxh64(body))
        if self.csum_type == 2:
            return hashlib.sha256(body).digest()
        if self.csum_type == 3:
            return hashlib.blake2b(body, digest_size=32).digest()
        return None

    # --- places -----------------------------------------------------------------

    def _add_chunk(self, logical, data):
        """Returns the item's length, or 0 for one that makes no sense."""
        if len(data) < 48:
            return 0
        size, _, _, kind = struct.unpack_from("<QQQQ", data)
        count, = struct.unpack_from("<H", data, 44)
        end = 48 + count * 32
        if not count or not size or end > len(data):
            return 0
        self._chunks[logical] = (size, kind, [
            struct.unpack_from("<QQ", data, 48 + i * 32)
            for i in range(count)])
        return end

    def _spread(self, logical, length):
        """Where a range of addresses is: [(bytes, [place of each copy that
        is here], what a missing one can be worked out from, or None)]. Empty
        if no chunk has all of it."""
        i = bisect.bisect_right(self._starts, logical) - 1
        if i < 0:
            return []
        start = self._starts[i]
        size, kind, stripes = self._chunks[start]
        at = logical - start
        if at + length > size:
            return []
        n = len(stripes)
        if n < 2 or not any(kind & bit for bit in STRIPED):
            return [(length, self._here(stripes, at), None)]
        lost = 1 if kind & RAID5 else 2 if kind & RAID6 else 0
        copies = 2 if kind & RAID10 else 1
        wide = n - lost if lost else n // copies
        if wide < 1:
            return []
        out = []
        while length > 0:
            number, inside = divmod(at, STRIPE)
            row, k = divmod(number, wide)
            m = min(STRIPE - inside, length)
            down = row * STRIPE + inside
            if lost:
                # Data and then parity, one device further on in each row.
                line = [stripes[(row + j) % n] for j in range(n)]
                around = ([self.at[d] + p + down if d in self.at else None
                           for d, p in line], k, wide)
                out.append((m, self._here(line[k:k + 1], down), around))
            else:
                out.append((m, self._here(
                    stripes[k * copies:(k + 1) * copies], down), None))
            at += m
            length -= m
        return out

    def _here(self, stripes, at):
        """The places on the devices that are here, the up to date first."""
        here = [(d in self.stale, i, self.at[d] + p + at)
                for i, (d, p) in enumerate(stripes) if d in self.at]
        return [x[2] for x in sorted(here)]

    def _places(self, logical, length=1):
        """Where each copy of a range is that is in one stretch."""
        got = self._spread(logical, length)
        return got[0][1] if len(got) == 1 else []

    def _runs_of(self, logical, length):
        """[(offset in the range, place or None, bytes)], with what follows
        on as one."""
        out, at = [], 0
        for n, places, _ in self._spread(logical, length) or \
                [(length, [], None)]:
            place = places[0] if places else None
            if out and (out[-1][1] is None if place is None else
                        out[-1][1] is not None and
                        out[-1][1] + out[-1][2] == place):
                out[-1] = out[-1][0], out[-1][1], out[-1][2] + n
            else:
                out.append((at, place, n))
            at += n
        return out

    def _fetch(self, logical, length):
        """The bytes of a range, or None if a part of it cannot be had. Where
        the image is cut short, zeros stand in for what is missing."""
        out = []
        for n, places, around in self._spread(logical, length):
            best = None
            for place in places:
                got = self.source.read_at(place, n)
                if len(got) == n:
                    best = got
                    break
                best = max(best or b"", got, key=len)
            if best is None or len(best) < n:
                made = _rebuild(self.source, around, n) if around else None
                best = made if made is not None else \
                    best and best.ljust(n, b"\0")
            if best is None:
                return None
            out.append(best)
        return b"".join(out) if out else None

    def _versions(self, logical, length):
        """Every copy of a tree block, then what parity says it was."""
        got = self._spread(logical, length)
        if len(got) != 1:
            whole = self._fetch(logical, length)
            if whole is not None:
                yield whole
            return
        _, places, around = got[0]
        for place in places:
            yield self.source.read_at(place, length)
        if around:
            # With two of parity, another one of the row can be wrong too.
            twice = len(around[0]) - around[2] > 1
            for other in [None] + (list(range(len(around[0])))
                                   if twice else []):
                made = _rebuild(self.source, around, length, other)
                if made is not None:
                    yield made

    # --- trees ------------------------------------------------------------------

    def _block(self, at, generation, level):
        """A tree block, or None. The first copy that is what the block above
        says it is, and whose checksum is right."""
        got = self._cache.get(at)
        if got is None:
            for raw in self._versions(at, self.node_size):
                got = self._parse(raw, at)
                if got is not None and self._sum_ok(raw):
                    break
                got = None
            if got is None:
                self._bad(at)
                return None
            self._cache[at] = got
            if len(self._cache) > CACHED_BLOCKS:
                self._cache.popitem(last=False)
        else:
            self._cache.move_to_end(at)
        if got.level != level or \
                generation is not None and got.generation != generation:
            self._bad(at)
            return None
        return got

    def _bad(self, at):
        self.damaged += 1
        self.damage.add(BAD_BLOCK, "block at %d" % at)

    def _parse(self, raw, at):
        if len(raw) < self.node_size or raw[32:48] != self.fsid:
            return None
        where, = struct.unpack_from("<Q", raw, 48)
        b = Block()
        b.generation, b.owner, count, b.level = struct.unpack_from(
            "<QQIB", raw, 80)
        entry = CHILD if b.level else ITEM
        if where != at or b.level > 7 or \
                101 + count * entry.size > len(raw):
            return None
        b.raw, b.keys, b.places = raw, [], []
        for x in entry.iter_unpack(raw[101:101 + count * entry.size]):
            b.keys.append(x[:3])
            b.places.append(x[3:])
        return b

    def _items(self, tree, first, last, unread=None):
        """(key, data) from `first` to `last`, both included. The places of
        the blocks that cannot be read are added to `unread`."""
        todo, seen = [tuple(tree[:3])], set()
        while todo:
            at, generation, level = todo.pop()
            # A tree has no block twice, whatever a damaged one says.
            if at in seen:
                continue
            seen.add(at)
            b = self._block(at, generation, level)
            if b is None:
                if unread is not None:
                    unread.append(at)
                continue
            i = bisect.bisect_left(b.keys, first)
            if b.level:
                # The child before may reach as far as `first`.
                i = i if i < len(b.keys) and b.keys[i] == first else \
                    max(0, i - 1)
                end = len(b.keys) if last is None else \
                    bisect.bisect_right(b.keys, last)
                todo += [(b.places[k][0], b.places[k][1], level - 1)
                         for k in range(end - 1, i - 1, -1)]
                continue
            for k in range(i, len(b.keys)):
                key = b.keys[k]
                if last is not None and key > last:
                    return
                yield key, self._data(b, k)

    def _before(self, tree, key):
        """The last item at or before a key, as (key, data), or None."""
        at, generation, level = tree[:3]
        while level >= 0:
            b = self._block(at, generation, level)
            i = bisect.bisect_right(b.keys, key) - 1 if b else -1
            if i < 0:
                return None
            if not level:
                return b.keys[i], self._data(b, i)
            (at, generation), level = b.places[i], level - 1
        return None

    @staticmethod
    def _data(b, k):
        at, size = b.places[k]
        return b.raw[101 + at:101 + at + size]

    def _of(self, tree, num, first, last=None, unread=None):
        """An inode's items of a type, or of a range of types, with what the
        log changes."""
        new = self.changed.get(tree, {}).get(num)
        if new is None:
            return self.stored(tree, num, first, last, unread)
        out = dict(self.stored(tree, num, first, last, unread))
        out.update((key, data) for key, data in new.items()
                   if first <= key[1] <= (last or first))
        return [(key, out[key]) for key in sorted(out)
                if out[key] is not None]

    def stored(self, tree, num, first, last=None, unread=None):
        """The same, as they are in the subvolume's own tree."""
        root = self.trees.get(tree)
        if root is None:
            return ()
        return self._items(root, (num, first, 0),
                           (num, first if last is None else last,
                            (1 << 64) - 1), unread)

    def _replay(self, level):
        """Works out what the log changes, or None if it cannot be read."""
        damaged, count = self.damaged, 0
        for key, data in self._items((self.log_root, self.generation + 1,
                                      level), (0, 0, 0), None):
            if key[:2] != (TREE_LOG, ROOT_ITEM) or len(data) < 239 or \
                    key[2] not in self.trees:
                continue
            gen, _, at = struct.unpack_from("<QQQ", data, 160)
            log = dict(self._items((at, gen, data[238]), (0, 0, 0), None))
            if self.damaged > damaged:
                break
            r = Replay(self, key[2], log, _refs, _names)
            try:
                gone = r.run()
            except struct.error:
                self.damaged += 1
                break
            by = self.changed[key[2]] = {}
            for k, v in r.changed.items():
                by.setdefault(k[0], {})[k] = v
            count += len(r.changed)
            self._gone_in_log += [(key[2], num) for num in gone]
        if self.damaged > damaged:
            self.changed, self._gone_in_log = {}, []
            return None
        return {"items": count, "subvolumes": len(self.changed)}

    # --- inodes -----------------------------------------------------------------

    @staticmethod
    def _node(tree, num):
        """One number for a file, or None if it would be too large."""
        tree = 0 if tree == FS_TREE else tree
        if num >> INODE_BITS or tree >> NODE_BITS - INODE_BITS:
            return None
        return tree << INODE_BITS | num

    @staticmethod
    def _split(node):
        return node >> INODE_BITS or FS_TREE, node & (1 << INODE_BITS) - 1

    def _live(self, tree, num):
        for _, data in self._of(tree, num, INODE_ITEM):
            if len(data) >= 160:
                return Inode(tree, num, data)
        return None

    def inode(self, node):
        if node is None or node <= 0:
            return None
        where = self._split(node)
        got = self._live(*where)
        if got is None and where in self.gone.inodes:
            got = Inode(where[0], where[1], self.gone.inodes[where][1], True)
        return got

    def _own(self, ino, kind):
        """[(offset, data)] of one type, live or left."""
        if not ino.gone:
            return [(key[2], data)
                    for key, data in self._of(ino.tree, ino.num, kind,
                                              unread=ino.unread)]
        left = self.gone.items.get((ino.tree, ino.num), {})
        return sorted((offset, data) for (k, offset), (_, data)
                      in left.items() if k == kind)

    # --- what is gone -----------------------------------------------------------

    @property
    def gone(self):
        if self._gone is None:
            self._gone = g = Gone()     # also while it is being filled
            self._find_gone(g)
            self._gone_since(g)
            self._name_gone(g)
        return self._gone

    def _find_gone(self, g):
        now = set()
        for tree, root in self.trees.items():
            if not _is_subvolume(tree):
                continue
            todo, seen = [root[:3]], set()
            while todo:
                at, generation, level = todo.pop()
                if at in seen:
                    continue
                seen.add(at)
                if not level:
                    now.add((tree, at))
                    continue
                b = self._block(at, generation, level)
                if b is not None:
                    todo += [(p[0], p[1], level - 1) for p in b.places]
        alive, left = {}, GONE_READ
        for start in self._starts:
            size, kind, _ = self._chunks[start]
            if not kind & METADATA:
                continue
            for at in range(0, size, 1 << 20):
                if left <= 0 or g.kept > GONE_KEEP:
                    g.whole = False
                    return
                piece = self._fetch(start + at, min(1 << 20, size - at))
                # What is on a missing device costs little, but a damaged
                # length can make it endless.
                left -= 1 << 20 if piece is not None else 1 << 12
                if piece is None:
                    continue
                if self.fsid not in piece:
                    continue
                for i in range(0, len(piece) - self.node_size + 1,
                               self.node_size):
                    if piece[i + 32:i + 48] != self.fsid or piece[i + 100]:
                        continue
                    owner, = struct.unpack_from("<Q", piece, i + 88)
                    if not _is_subvolume(owner) or \
                            (owner, start + at + i) in now:
                        continue
                    raw = piece[i:i + self.node_size]
                    b = self._parse(raw, start + at + i)
                    if b is not None and self._sum_ok(raw):
                        self._old_block(g, b, alive)

    def _gone_since(self, g):
        """Files the log says were deleted: their items are still in the
        trees, which the log has not been written to."""
        alive = {}
        for tree, num in self._gone_in_log:
            rows = list(self.stored(tree, num, 0, 255))
            folders = {parent for key, data in rows
                       if key[1] in (INODE_REF, INODE_EXTREF)
                       for parent, _, _ in _refs(key[1], key[2], data)}
            for parent in folders:
                rows += [x for x in self.stored(tree, parent, DIR_INDEX)
                         if any(n[0] == num for n in _names(x[1]))]
            self._old_items(g, tree, self.generation, rows, alive)

    def _old_block(self, g, b, alive):
        self._old_items(g, b.owner, b.generation, (
            (key, self._data(b, k)) for k, key in enumerate(b.keys)), alive)

    def _old_items(self, g, tree, gen, rows, alive):
        def lives(num):
            where = tree, num
            if where not in alive:
                alive[where] = self._live(*where) is not None
            return alive[where]

        for (num, kind, offset), data in rows:
            if num < FIRST_FREE or num > LAST_FREE:
                continue
            where = tree, num
            if kind == DIR_INDEX:
                for to, tkind, name, _, ftype in _names(data):
                    if tkind == ROOT_ITEM:
                        if to in self.trees:
                            continue
                        child = to, FIRST_FREE
                    elif tkind == INODE_ITEM and not lives(to):
                        child = tree, to
                    else:
                        continue
                    self._newest(g.named, child, gen,
                                 (tree, num, name, ftype))
                continue
            if kind not in (INODE_ITEM, INODE_REF, INODE_EXTREF, XATTR_ITEM,
                            EXTENT_DATA) or lives(num):
                continue
            if kind == INODE_ITEM:
                if len(data) < 160:
                    continue
                # One that has lost its last name is on its way out: what it
                # was before that says more.
                rank = bool(struct.unpack_from("<I", data, 40)[0]), gen
                if where not in g.inodes or g.inodes[where][0] < rank:
                    g.inodes[where] = rank, data
            elif kind in (INODE_REF, INODE_EXTREF):
                for parent, _, name in _refs(kind, offset, data):
                    self._newest(g.refs, where, gen,
                                 (tree, parent, name, 0))
            else:
                have = g.items.setdefault(where, {})
                old = have.get((kind, offset))
                if old is None or old[0] < gen:
                    have[kind, offset] = gen, data
            g.kept += len(data) + 200

    @staticmethod
    def _newest(have, where, gen, name):
        """Keeps the names in the newest block that has any: a file that was
        renamed and then deleted is listed once."""
        old = have.get(where)
        if old is None or old[0] < gen:
            have[where] = gen, [name]
        elif old[0] == gen and name not in old[1]:
            old[1].append(name)

    def _name_gone(self, g):
        for child in set(g.refs) | set(g.named):
            by_folder = g.named.get(child, (0, []))
            names = by_folder[1] if child[1] == FIRST_FREE \
                else g.refs.get(child, by_folder)[1]
            for tree, parent, name, ftype in names:
                if (tree, parent) == child:
                    continue
                ftype = ftype or next(
                    (n[3] for n in by_folder[1] if n[3]), 0)
                g.folders.setdefault((tree, parent), []).append(
                    (name, child, ftype))

    def _in_use(self, start, length):
        """The generation of an extent that has some of this space now, or
        None."""
        root = self.trees.get(EXTENT_TREE)
        if root is None:
            return None
        near = self._before(root, (start + length - 1, EXTENT_ITEM,
                                   (1 << 64) - 1))
        for _ in range(64):             # past what is not an extent
            if near is None or near[0][1] == EXTENT_ITEM:
                break
            num, kind, _ = near[0]
            near = self._before(root, (num, kind - 1, (1 << 64) - 1) if kind
                                else (num - 1, 255, (1 << 64) - 1))
        if near is None or near[0][1] != EXTENT_ITEM or \
                near[0][0] + near[0][2] <= start or len(near[1]) < 16:
            return None
        return struct.unpack_from("<Q", near[1], 8)[0]

    # --- content ----------------------------------------------------------------

    def extents(self, ino):
        out = []
        for at, raw in self._own(ino, EXTENT_DATA):
            if len(raw) < 21 or raw[20] > 2 or raw[20] and len(raw) < 53:
                continue
            x = Extent(at, raw)
            x.gone = ino.gone
            if not x.length or out and at < out[-1].at + out[-1].length:
                if not ino.gone or not x.length:
                    continue
                # Two old blocks disagree about this part: the extent
                # written last is the one the file had.
                if x.generation <= out[-1].generation:
                    continue
                out.pop()
            out.append(x)
        return out

    def _unpack(self, x):
        """The whole of a compressed extent."""
        if x.whole > MAX_PACKED or \
                x.inline is None and x.disk_length > MAX_PACKED:
            raise ValueError("A compressed extent is of an implausible size.")
        data = x.inline if x.inline is not None else \
            self._stored(x, 0, x.disk_length)
        try:
            if x.packed == 1:
                out = zlib.decompressobj().decompress(data, x.whole)
            elif x.packed == 2:
                out = self._unlzo(data, x)
            else:
                out = zstd_decompress(data, max(x.whole, self.sector))
        except (ValueError, zlib.error) as exc:
            raise ValueError("The compressed content at file offset %d cannot "
                             "be read: %s" % (x.at, exc))
        return out[:x.whole].ljust(x.whole, b"\0")

    def _unlzo(self, data, x):
        """Pieces of up to a sector, each with its length before it. A length
        is never split over two sectors of the packed data."""
        if len(data) < 8:
            raise ValueError("the data is cut short")
        total, = struct.unpack_from("<I", data)
        out, at = b"", 4
        while at + 4 <= min(total, len(data)) and len(out) < x.whole:
            left = self.sector - at % self.sector
            if left < 4:
                at += left
            if at + 4 > len(data):
                break
            n, = struct.unpack_from("<I", data, at)
            out += lzo1x_decompress(data[at + 4:at + 4 + n], self.sector)[0]
            at += 4 + n
        return out

    def _stored(self, x, off, length):
        """`length` bytes from `off` in an extent, as they are on disk."""
        first = (x.disk + off) // self.sector * self.sector
        skip = x.disk + off - first
        size = -(-(skip + length) // self.sector) * self.sector
        got = self._fetch(first, size)
        if got is not None:
            # Of a deleted file's space the volume keeps no checksums, or
            # those of what is there now.
            if not x.gone:
                got = self._checked(first, got)
            return got[skip:skip + length]
        got = self._fetch(x.disk + off, length)
        if got is None:
            raise ValueError("Part of this file (from offset %d) is not on "
                             "%s.%s" % (x.at, "this device" if
                                        len(self.at) < 2 else
                                        "the devices here",
                                        self._elsewhere()))
        return got

    def _sums(self, logical, end):
        """{address of a sector: its checksum}, for those that have one."""
        tree, out = self.trees.get(SUM_TREE), {}
        size = len(self._sum(b"") or b"")
        if tree is None or not size:
            return out
        items = [self._before(tree, (SUMS, SUM_ITEM, logical))]
        items += self._items(tree, (SUMS, SUM_ITEM, logical + 1),
                             (SUMS, SUM_ITEM, end - 1))
        for item in items:
            if item is None or item[0][:2] != (SUMS, SUM_ITEM):
                continue
            at, sums = item[0][2], item[1]
            n = max(0, (logical - at) // self.sector)
            for i in range(n, min(len(sums) // size,
                                  -(-(end - at) // self.sector))):
                out[at + i * self.sector] = sums[i * size:(i + 1) * size]
        return out

    def _checked(self, logical, data):
        """Content as it was read, with each sector that does not match its
        checksum taken from another copy that does. Where there is none it
        stays, and its address is kept in `_wrong`."""
        sector, out = self.sector, None
        for at, want in self._sums(logical, logical + len(data)).items():
            i = at - logical
            if self._sum(data[i:i + sector]) == want:
                continue
            for other in self._versions(at, sector):
                if self._sum(other) == want:
                    out = out or bytearray(data)
                    out[i:i + sector] = other
                    self._mark(at, OTHER_COPY)
                    break
            else:
                self._mark(at, WRONG_SUM)
        return data if out is None else bytes(out)

    def _mark(self, at, text):
        if len(self._wrong) < MOST:
            self._wrong[at] = text

    def _tell(self, x, entry):
        """Note the sectors of an extent that were found to be wrong."""
        if x.inline is not None or not x.disk or x.gone or not self._wrong:
            return
        first = x.disk if x.packed else x.disk + x.skip
        end = first + (x.disk_length if x.packed else x.length)
        path = entry.get("path") or entry.get("name") or ""
        for at in range(first // self.sector * self.sector, end, self.sector):
            text = self._wrong.get(at)
            if text:
                self.damage.add(text, path if x.packed else
                                "%s from offset %d" % (path, x.at + max(
                                    0, at - first)), entry.get("id"))
                if x.packed:
                    break

    def _piece(self, x, off, length):
        """`length` bytes from `off` in an extent's part of the file."""
        if x.encoded:
            raise ValueError("This file is encoded in a way Strata does not "
                             "read.")
        if x.packed:
            if x.packed not in PACKED:
                raise ValueError("This file is compressed in a way Strata "
                                 "does not know (%d)." % x.packed)
            key = x.disk or (x.inline, x.whole)
            if self._last[0] != key:
                self._last = key, self._unpack(x)
            at = x.skip + off
            return self._last[1][at:at + length]
        if x.inline is not None:
            return x.inline[off:off + length]
        if x.unwritten or not x.disk:
            return bytes(length)
        return self._stored(x, x.skip + off, length)

    def _size(self, ino):
        return 0 if ino.is_dir else ino.size

    def _for(self, entry, stream):
        if stream:
            raise UnsupportedStream("Btrfs", stream)
        ino = self.inode(entry["inode"])
        if ino is None:
            no_record(entry)
        return ino

    def taken_by(self, entry, stream=""):
        """Each extent has the number of the transaction that wrote it, so
        an extent there now with another number is not this file's."""
        ino = self.inode(entry["inode"])
        extents = [x for x in self.extents(ino)
                   if x.disk or x.inline is not None] \
            if ino is not None and ino.gone else []
        for x in extents:
            if x.inline is not None or self._in_use(
                    x.disk, x.disk_length) in (None, x.generation):
                return None
        return reused.AnothersContent("") if extents else None

    def read_file(self, entry, max_bytes=None, stream=""):
        reused.refuse(self, entry, stream)
        ino = self._for(entry, stream)
        if ino is None:
            return b""
        size = self._size(ino)
        return self._read(ino, 0, size if max_bytes is None
                          else min(size, max_bytes), entry)

    def read_range(self, entry, off, length, stream=""):
        reused.refuse(self, entry, stream)
        ino = self._for(entry, stream)
        return b"" if ino is None else self._read(ino, off, length,
                                                     entry)

    def _read(self, ino, off, length, entry):
        end = min(off + length, self._size(ino))
        if off < 0 or off >= end:
            return b""
        out, at = [], off
        ino.unread = []
        for x in self.extents(ino):
            if x.at >= end:
                break
            if x.at + x.length <= at:
                continue
            if x.at > at:
                self._known(ino, at)
                out.append(bytes(x.at - at))        # a hole
                at = x.at
            n = min(end, x.at + x.length) - at
            try:
                out.append(self._piece(x, at - x.at, n).ljust(n, b"\0"))
            finally:
                self._tell(x, entry)
            at += n
        if end > at:
            self._known(ino, at)
            out.append(bytes(end - at))
        return b"".join(out)

    @staticmethod
    def _known(ino, at):
        """Nothing was found for a part of a file. That is a hole, unless the
        records could not all be read."""
        if ino.unread:
            raise ValueError(UNREAD % at)

    def runs(self, ino):
        """Where the content is, holes included, end to end. A compressed
        file's are the places of its packed extents."""
        return self._layout(ino)[0]

    def _layout(self, ino):
        """(runs, whether any is compressed, how many are elsewhere)"""
        out, at, gaps = [], 0, 0
        self._made = 0
        packed = False
        ino.unread = []

        def hole(start, length):
            return {"offset": 0, "length": length, "block": 0,
                    "blocks": -(-length // self.sector),
                    "logical": start // self.sector, "sparse": True,
                    "initialised": True}

        for x in self.extents(ino):
            if x.inline is not None:
                # Kept in the tree. More extents can follow it.
                at = -(-x.length // self.sector) * self.sector
                continue
            if x.at > at and not ino.unread:
                out.append(hole(at, x.at - at))
            at = x.at + x.length
            if not x.disk:
                out.append(hole(x.at, x.length))
                continue
            first, length = x.disk + x.skip, x.length
            if x.packed:
                packed = True
                first, length = x.disk, x.disk_length
            unpacked = x.length
            for off, start, n in self._runs_of(first, length):
                if start is None:
                    # On a device that is not here.
                    if self._fetch(first + off, min(n, self.sector)) is None:
                        gaps += 1
                    else:
                        self._made += 1
                    continue
                r = {"offset": start, "length": n,
                     "block": start // self.sector,
                     "blocks": -(-n // self.sector),
                     "logical": (x.at + (0 if x.packed else off))
                     // self.sector, "sparse": False,
                     "initialised": not x.unwritten}
                if x.packed:
                    r["compression"] = PACKED.get(x.packed, str(x.packed))
                    r["unpacked"], unpacked = unpacked, 0
                out.append(r)
        whole = -(-ino.size // self.sector) * self.sector
        if whole > at and ino.kind == "file" and not gaps \
                and not self._made and not ino.unread:
            out.append(hole(at, whole - at))
        for r in out:
            r["used"] = r["length"] if "unpacked" in r else max(0, min(
                r["length"], ino.size - r["logical"] * self.sector))
        return out, packed, gaps

    # --- folders ----------------------------------------------------------------

    def listdir(self, node=None, path="/"):
        ino = self.inode(self.root_node if node is None else node)
        if ino is None or not ino.is_dir:
            return []
        out = []
        for _, data in self._own(ino, DIR_INDEX):
            for num, kind, name, _, ftype in _names(data):
                if kind == ROOT_ITEM:
                    # A snapshot has the names of the subvolumes in what it
                    # is a snapshot of, and not the subvolumes.
                    here = num in self.trees and self._holds(ino, num, name)
                    where = (num, FIRST_FREE) if here else None
                else:
                    where = ino.tree, num
                child = self._live(*where) if where else None
                out.append(self._entry(name, num, where, ftype, child, path))
        g = self.gone
        seen = set()
        for name, where, ftype in g.folders.get((ino.tree, ino.num), ()):
            if (name, where) in seen:
                continue
            seen.add((name, where))
            raw = g.inodes.get(where)
            e = self._entry(name, where[0] if where[1] == FIRST_FREE
                            else where[1], where, ftype,
                            raw and Inode(where[0], where[1], raw[1], True),
                            path)
            e["deleted"] = True
            if raw is None and not e["is_dir"]:
                e["name_only"] = True
            out.append(e)
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower(),
                                e["deleted"]))
        return out

    def _holds(self, ino, tree, name):
        key = (ino.tree, ROOT_REF, tree)
        for _, data in self._items(self.tree_root, key, key):
            if len(data) > 18 and data[18:] == name and \
                    struct.unpack_from("<Q", data)[0] == ino.num:
                return True
        return False

    def _entry(self, name, num, where, ftype, child, path):
        """`child` is None when only the name is known. The entry's node is
        then negative and opens nothing."""
        name = name.decode("utf-8", "replace")
        kind = child.kind if child is not None else TYPES.get(ftype, "")
        node = self._node(*where) if child is not None else None
        if node is None:
            child, node = None, -(num & (1 << NODE_BITS) - 1)
        e = {
            "name": name, "path": path.rstrip("/") + "/" + name,
            "inode": node, "number": child.num if child is not None else num,
            "is_dir": kind == "dir", "deleted": False, "type": kind,
            "size": self._size(child) if child is not None else 0,
            "mode": statmod.filemode(child.mode) if child is not None
            else None,
            "uid": child.uid if child is not None else None,
            "gid": child.gid if child is not None else None,
            "links": child.links if child is not None else None,
            "created": child.otime if child is not None else None,
            "modified": child.mtime if child is not None else None,
            "accessed": child.atime if child is not None else None,
            "changed": child.ctime if child is not None else None,
            "deleted_at": None, "system": False, "id": "btrfs:%d" % node,
        }
        if child is not None and child.tree != FS_TREE:
            e["subvolume"] = child.tree
        return e

    # --- details ----------------------------------------------------------------

    def xattrs(self, ino, cap=XATTR_VALUE_CAP):
        """[(name, value up to `cap` bytes, whole size)]"""
        return [(name.decode("utf-8", "replace"), value[:cap], len(value))
                for _, data in self._own(ino, XATTR_ITEM)
                for _, _, name, value, _ in _names(data)]

    def stat(self, entry):
        node = entry["inode"]
        info = {"filesystem": self.name, "cluster_size": self.sector,
                "inode": entry.get("number", self._split(abs(node))[1])}
        ino = self.inode(node)
        if ino is None:
            info["recovery"] = (
                "Only the name was found, in an older copy of the folder. "
                "Nothing else about the file is left in the old tree blocks."
                if entry.get("deleted") else
                "The folder has this name and there is nothing behind it "
                "here. In a snapshot that is how a subvolume inside the "
                "original shows, as its content is not part of the snapshot. "
                "Otherwise the volume is damaged.")
            return info
        info.update(uid=ino.uid, gid=ino.gid, links=ino.links,
                    mode=statmod.filemode(ino.mode), inode=ino.num,
                    subvolume=ino.tree, flags="0x%04X" % ino.flags,
                    generation=ino.generation)
        attrs = self.xattrs(ino)
        if attrs:
            info["xattrs"] = [
                {"name": n, "size": size, "truncated": size > len(v),
                 "value": base64.b64encode(v).decode("ascii")}
                for n, v, size in attrs]
        notes = []
        extents = self.extents(ino)
        runs, packed, gaps = self._layout(ino)
        info["mapping"] = "none" if not extents else \
            "extents" if any(x.inline is None for x in extents) else "inline"
        if info["mapping"] == "extents" and extents[0].inline is not None:
            notes.append("The first %d bytes are kept in the volume's tree "
                         "and have no place of their own."
                         % extents[0].length)
        how = sorted({PACKED.get(x.packed, str(x.packed))
                      for x in extents if x.packed})
        if how:
            notes.append("Compressed with %s." % " and ".join(how))
        if runs:
            info["runs"] = runs
            if packed:
                info["runs_compressed"] = True
            tail, last = ino.size % self.sector, runs[-1]
            if tail and not packed and not gaps and not ino.unread and \
                    ino.kind == "file" and \
                    not last["sparse"] and last["initialised"] and \
                    0 <= last["length"] - last["used"] < self.sector:
                info["slack"] = {
                    "offset": last["offset"] + last["used"],
                    "length": self.sector - tail}
            if any(not r["initialised"] for r in runs):
                notes.append("Some of the space was set aside and never "
                             "written. It reads as zeros, and may still hold "
                             "earlier content on disk.")
        if ino.unread:
            notes.append("A block of the volume's records that says where "
                         "this file's content is cannot be read. The places "
                         "of the other parts are given, and the file is only "
                         "read as far as they go.")
        if gaps:
            notes.append("Part of the content is not on %s." % (
                "this device" if len(self.at) < 2 else "the devices here")
                + self._elsewhere())
        if self._made:
            notes.append("Part of the content was on a device that is not "
                         "here. It is worked out from the other devices' "
                         "data and parity, and has no place in the image."
                         + self._elsewhere())
        if ino.gone:
            info["recovery"] = self._recovery(ino, extents, info)
            reused.tell(self, entry, info, info["recovery"])
        if notes:
            info["note"] = " ".join(notes)
        return info

    def _recovery(self, ino, extents, info):
        text = ("Found in an older copy of the volume's tree blocks, which "
                "say what the file was like when they were written. Btrfs "
                "does not record when it was deleted.")
        if ino.kind not in ("file", "symlink"):
            return text
        covered = sum(x.length for x in extents)
        if ino.size and not extents:
            return text + (" Where its content was is not known, so it reads "
                           "as zeros.")
        used = 0
        for x in extents:
            if x.inline is None and x.disk:
                now = self._in_use(x.disk, x.disk_length)
                if now is not None and now != x.generation:
                    used += 1
                    info["blocks_reused"] = info.get("blocks_reused", 0) + \
                        x.disk_length // self.sector
        if used:
            text += (" The space of %d of its %d extents has been given to "
                     "other files since, so that part of the content is "
                     "theirs." % (used, len(extents)))
        elif any(x.inline is None and x.disk for x in extents):
            text += (" No other file has its space now. It may have been "
                     "used in between, so verify the content before relying "
                     "on it.")
        if covered < ino.size:
            text += (" Parts for which no extent was found read as zeros: "
                     "they were holes, or their record is gone.")
        return text

    def clean(self):
        """False when there was a log of changes to replay. The trees
        themselves are always whole."""
        return not self.log_root

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        kinds = {}
        for size, kind, stripes in self._chunks.values():
            what = "data" if kind & DATA else \
                "metadata" if kind & METADATA else "system"
            kinds.setdefault(what, set()).add(
                PROFILES.get(kind & 0x7F8, "unknown"))
        return {
            "type": self.name, "label": self.label, "uuid": self.uuid,
            "block_size": self.sector, "cluster_size": self.sector,
            "node_size": self.node_size, "size": self.total_bytes,
            "used": self.used_bytes, "generation": self.generation,
            "devices": self.devices, "device": self.devid,
            "devices_here": len(self.at),
            "profiles": {k: sorted(v) for k, v in sorted(kinds.items())},
            "checksum": {0: "crc32c", 1: "xxhash64", 2: "sha256",
                         3: "blake2b"}.get(self.csum_type, "unknown"),
            "subvolumes": sum(1 for t in self.trees if t != FS_TREE
                              and _is_subvolume(t)),
            "features": [n for bit, n in FEATURES if self.incompat & bit],
            "damaged_blocks": self.damaged, "clean": self.clean(),
            "log_replayed": self.replayed,
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        """Every extent of a file, from the volume's own list of them, which
        has those of snapshots once."""
        out = []
        for key, data in self._items(self.trees[EXTENT_TREE], (0, 0, 0),
                                     None) if EXTENT_TREE in self.trees \
                else ():
            if key[1] == EXTENT_ITEM and len(data) >= 24 and \
                    struct.unpack_from("<Q", data, 16)[0] & DATA:
                out += self._taken(key[0], key[2])
        for by in self.changed.values():
            for items in by.values():
                for key, data in items.items():
                    if key[1] == EXTENT_DATA and data and len(data) >= 53:
                        x = Extent(key[2], data)
                        if x.disk:
                            out += self._taken(x.disk, x.disk_length)
        return out

    def _taken(self, logical, length):
        """(start, end) of every copy of a range, and of the parity of it."""
        out = []
        for n, places, around in self._spread(logical, length):
            out += [(p, p + n) for p in places]
            if around:
                out += [(p, p + n) for p in around[0][around[2]:]
                        if p is not None]
        return out
