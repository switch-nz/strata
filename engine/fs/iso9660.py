"""ISO 9660, the filesystem of optical discs and of the images made for them,
with its Joliet and Rock Ridge extensions and earlier sessions.

A disc can hold several trees over the same data: one with short names, one
with Joliet's longer ones, and, on a disc written to more than once, the trees
of earlier sessions. A drive shows one of them. This reader shows that one,
and puts what only the others list in folders of its own at the root, whose
names start with "$": a file that a later session removed or replaced is still
on the disc whole, and a file can be left out of one of the trees on purpose.

An entry is known by where its directory record is, in bytes."""
import datetime
import stat
import struct
import zlib

from ..text import t as _t
from .damage import Damage
from .ranges import read_runs
from .streams import UnsupportedStream

SECTOR = 2048
MARK = b"CD001"
FIRST = 16                      # the first descriptor's sector
MAX_DIRECTORY = 64 << 20
MAX_ENTRIES = 1000000
MAX_SESSIONS = 200
SESSION_GAP = 12500             # sectors between two sessions of a CD, at most
ZISOFS = b"\x37\xE4\x53\x96\xC9\xDB\xD6\x07"

HIDDEN, DIRECTORY, ASSOCIATED, MORE = 1, 2, 4, 0x80

FLOPPIES = {1: 1200 << 10, 2: 1440 << 10, 3: 2880 << 10}


def detect(source, offset=0):
    d = source.read_at(offset + FIRST * SECTOR, 7)
    return len(d) == 7 and d[1:6] == MARK and d[0] in (0, 1, 2, 3, 255) \
        and _descriptor(source, offset, FIRST) is not None


def _descriptor(source, offset, sector):
    """The primary volume descriptor in the set that starts at `sector`."""
    for n in range(sector, sector + 32):
        d = source.read_at(offset + n * SECTOR, SECTOR)
        if len(d) < SECTOR or d[1:6] != MARK or d[0] == 255:
            return None
        if d[0] == 1:
            return d if _sound(d) else None
    return None


def _sound(d):
    size = struct.unpack_from("<H", d, 128)[0]
    root = d[156:190]
    return size in (512, 1024, 2048) and root[0] == 34 and \
        root[25] & DIRECTORY and struct.unpack_from("<I", root, 2)[0] > 0


def udf(source, offset=0):
    """Whether the disc has a UDF volume as well: its mark is among the
    descriptors or just after them."""
    for n in range(FIRST, FIRST + 48):
        d = source.read_at(offset + n * SECTOR, 6)[1:6]
        if d in (b"NSR02", b"NSR03"):
            return True
        if d not in (MARK, b"BEA01", b"BOOT2", b"CDW02"):
            return False
    return False


def _when(y, mo, d, h, mi, s, zone):
    """In UTC. `zone` is the offset from it, in quarters of an hour."""
    if not (y or mo or d):
        return None
    try:
        at = datetime.datetime(y, mo, d, h, mi, min(s, 59))
        if not -48 <= zone <= 56:
            return at.isoformat()       # no such zone: as recorded
        return (at - datetime.timedelta(minutes=15 * zone)).isoformat() + "Z"
    except (ValueError, OverflowError):
        return None


def short_time(b):
    if len(b) < 7 or not any(b[:6]):
        return None
    return _when(1900 + b[0], b[1], b[2], b[3], b[4], b[5],
                 struct.unpack("b", b[6:7])[0])


def long_time(b):
    if len(b) < 17 or not b[:16].isdigit():
        return None
    s = b[:14].decode("ascii")
    return _when(int(s[:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                 int(s[10:12]), int(s[12:14]),
                 struct.unpack("b", b[16:17])[0])


def _text(b):
    return b.decode("ascii", "replace").rstrip(" \x00")


class Tree:
    """One way into the disc: a volume descriptor and the directories under
    it."""

    def __init__(self, fs, sector, d, root=None):
        self.sector = sector
        self.joliet = d[0] == 2
        self.block = struct.unpack_from("<H", d, 128)[0]
        self.blocks = struct.unpack_from("<I", d, 80)[0]
        self.table = (struct.unpack_from("<I", d, 140)[0] * self.block,
                      struct.unpack_from("<I", d, 132)[0])
        self.tables = [(n * self.block, self.table[1]) for n in
                       struct.unpack_from("<II", d, 140) +
                       struct.unpack_from(">II", d, 148) if n]
        self.root = sector * SECTOR + 156 if root is None else root
        raw = d[40:72]
        self.label = raw.decode("utf-16-be", "replace").rstrip(" \x00") \
            if self.joliet else _text(raw)
        self.system = _text(d[8:40])
        self.publisher = _text(d[318:446])
        self.preparer = _text(d[446:574])
        self.application = _text(d[574:702])
        self.created, self.modified, self.expires, self.effective = (
            long_time(d[k:k + 17]) for k in (813, 830, 847, 864))
        self.skip = None        # Rock Ridge: bytes before the first field
        at, size = fs.extent(d[156:190], self)
        first = fs.source.read_at(at, 255)
        self.sound = len(first) > 33 and first[0] >= 34 and \
            fs.extent(first, self)[0] == at
        if self.sound and not self.joliet:
            area = first[34:first[0]]
            if len(area) > 6 and area[:2] == b"SP" and \
                    area[4:6] == b"\xBE\xEF":
                self.skip = area[6]

    @property
    def rock(self):
        return self.skip is not None


class Iso9660:
    name = "ISO 9660"
    root_node = 0

    def __init__(self, source):
        self.source = source
        self.size = getattr(source, "size", 0) or 0
        self.findings, self.damage = [], Damage()
        self._made = {}         # folders of this reader's own: node -> entries
        self._trees_of = {}     # directory's node -> tree
        self._known = {}        # node -> entry
        self._extra = None
        sets = [self._read_set(FIRST)]
        if not sets[0]:
            raise ValueError("Not an ISO 9660 volume.")
        self.sessions = self._sessions(sets[0])
        now = self.sessions[-1]
        self.primary = now[0]
        joliet = [t for t in now if t.joliet and t.sound]
        self.tree = self.primary if self.primary.rock or not joliet \
            else joliet[0]
        if not self.tree.sound:
            sound = [t for t in now if t.sound]
            if sound:
                self.tree = sound[0]
            else:
                self._say(_t("iso.root_damaged"))
        self.block = self.tree.block
        self.udf = udf(source)
        if self.udf:
            self.findings.append(_t("iso.udf"))
        need = max(t.blocks * t.block for t in now)
        if self.size and need > self.size:
            self._say(_t("iso.short") % (need, self.size))
        if len(self.sessions) > 1:
            self.findings.append(_t("iso.sessions") % len(self.sessions))

    # --- volume descriptors -----------------------------------------------------

    def _read_set(self, sector):
        """The trees of the descriptors that start at `sector`, primary
        first."""
        out = []
        for n in range(sector, sector + 32):
            d = self.source.read_at(n * SECTOR, SECTOR)
            if len(d) < SECTOR or d[1:6] != MARK or d[0] == 255:
                break
            if d[0] == 1 and _sound(d) and not any(
                    not t.joliet for t in out):
                out.insert(0, Tree(self, n, d))
            elif d[0] == 2 and _sound(d) and \
                    d[88:91] in (b"%/@", b"%/C", b"%/E"):
                out.append(Tree(self, n, d))
            elif d[0] == 0 and d[7:30] == b"EL TORITO SPECIFICATION":
                self._boot = struct.unpack_from("<I", d, 71)[0] * SECTOR
        return out if out and not out[0].joliet else []

    _boot = 0

    def _sessions(self, first):
        """Each session's trees, the oldest first and the one a drive shows
        last."""
        found = {FIRST: first}
        root = self.extent(self.source.read_at(first[0].root, 34), first[0])
        if min(first[0].table[0], root[0]) > 4 * FIRST * SECTOR:
            # The descriptors at the start are a copy of the last session's,
            # as a DVD or a file that was added to has. The sessions
            # themselves start at multiples of 16 sectors.
            boot = self._boot
            earlier = self._first_session(first[0], root[0])
            for n in range(2 * FIRST, self.size // SECTOR, 16):
                if self.source.read_at(n * SECTOR, 6) == b"\x01" + MARK:
                    got = self._read_set(n)
                    if got and got[0].sound and \
                            got[0].table != first[0].table:
                        earlier.append(got)
                        if len(earlier) == MAX_SESSIONS:
                            break
            self._boot = boot
            return earlier + [first]
        # A CD's sessions follow one another, each after a gap; each has its
        # own descriptors and lists the files kept from those before.
        at, last = FIRST, first
        while len(found) < MAX_SESSIONS:
            nxt = None
            start = at - FIRST
            for end in sorted({last[0].blocks * last[0].block // SECTOR,
                               start + last[0].blocks * last[0].block
                               // SECTOR}):
                if end > at:
                    nxt = self._next_session(end)
                    if nxt:
                        break
            if not nxt:
                break
            at, last = nxt
            found[at] = last
        return [found[n] for n in sorted(found)]

    def _first_session(self, last, root):
        """The trees of a first session whose descriptors were written over by
        the last one's. Its root folders are where they were, just after: a
        root folder names itself as its own parent."""
        found, d = [], bytearray(self.source.read_at(last.sector * SECTOR,
                                                     SECTOR))
        d[40:72] = b" " * 32
        for n in range(FIRST + 1, min(16 * FIRST, root // SECTOR)):
            b = self.source.read_at(n * SECTOR, SECTOR)
            size = b[0] if b else 0
            if size < 34 or len(b) < size + 34 or b[32:34] != b"\1\0" or \
                    b[size + 32:size + 34] != b"\1\1" or \
                    not b[25] & DIRECTORY:
                continue
            at = self.extent(b, last)
            if at[0] != n * SECTOR or self.extent(b[size:], last) != at:
                continue
            d[156:190] = b[:34]
            d[0] = 1
            tree = Tree(self, n, bytes(d), n * SECTOR)
            names = [rec[33:33 + rec[32]] for _at, rec in
                     self._records(*at)][2:]
            if tree.sound and not tree.rock and names and \
                    all(b"\0" in name for name in names):
                d[0] = 2
                tree = Tree(self, n, bytes(d), n * SECTOR)
            if tree.sound:
                tree.tables = []
                found.append(tree)
        return [found] if found else []

    def _next_session(self, end):
        want = b"\x01" + MARK
        stop = min(end + SESSION_GAP, self.size // SECTOR)
        for n in range(end, stop, 256):
            d = self.source.read_at(n * SECTOR, 256 * SECTOR)
            at = d.find(want)
            while at >= 0:
                if at % SECTOR == 0 and n + at // SECTOR < stop:
                    got = self._read_set(n + at // SECTOR)
                    if got and got[0].sound:
                        return n + at // SECTOR, got
                at = d.find(want, at + 1)
        return None

    # --- directories ------------------------------------------------------------

    @staticmethod
    def extent(record, tree):
        """(byte position, length) of what a record points at. Its extended
        attributes, if it has any, come first."""
        at, = struct.unpack_from("<I", record, 2)
        size, = struct.unpack_from("<I", record, 10)
        return (at + record[1]) * tree.block, size

    def _records(self, at, size):
        """(position, record) for each entry of a directory."""
        if size > MAX_DIRECTORY:
            self._say(_t("iso.big_directory") % (at, size))
            size = MAX_DIRECTORY
        data = self.source.read_at(at, size)
        i = 0
        while i < len(data):
            n = data[i]
            if n == 0:                  # the rest of the sector is unused
                if not i % SECTOR:      # but never all of it
                    self._say(_t("iso.directory_damaged") % (at + i))
                i = (i // SECTOR + 1) * SECTOR
                continue
            rec = data[i:i + n]
            if n < 34 or len(rec) < n or 33 + rec[32] > n:
                self._say(_t("iso.directory_damaged") % (at + i))
                i = (i // SECTOR + 1) * SECTOR
                continue
            yield at + i, rec
            i += n

    def _say(self, text, damaged=True):
        if damaged:
            self.damage.add(text)
        if text not in self.findings and len(self.findings) < 50:
            self.findings.append(text)

    def _fields(self, rec, tree):
        """Rock Ridge's fields of a record, with those kept elsewhere."""
        at = 33 + rec[32] + (1 - rec[32] % 2)
        area, seen = rec[at + tree.skip:], set()
        while True:
            more, i = None, 0
            while i + 4 <= len(area):
                sig, n = area[i:i + 2], area[i + 2]
                if n < 4 or i + n > len(area) or sig == b"ST":
                    break
                body = area[i + 4:i + n]
                if sig == b"CE" and len(body) >= 24:
                    more = struct.unpack_from("<I", body, 0)[0] * tree.block \
                        + struct.unpack_from("<I", body, 8)[0], \
                        struct.unpack_from("<I", body, 16)[0]
                else:
                    yield sig, body
                i += n
            if not more or more in seen or len(seen) > 64:
                return
            seen.add(more)
            area = self.source.read_at(more[0], min(more[1], 65536))

    @staticmethod
    def _link(parts):
        out = []
        for flags, text in parts:
            if flags & 2:
                text = b"."
            elif flags & 4:
                text = b".."
            elif flags & 8:
                out = [""]
                continue
            out.append(text.decode("utf-8", "surrogateescape"))
        return "/".join(out) if out != [""] else "/"

    def _rock(self, rec, tree, e):
        name, parts, joined = b"", [], False
        for sig, b in self._fields(rec, tree):
            if sig == b"NM" and b:
                if not b[0] & 6:
                    name += b[1:]
            elif sig == b"PX" and len(b) >= 32:
                mode, = struct.unpack_from("<I", b, 0)
                e["mode"] = stat.filemode(mode)
                e["links"], = struct.unpack_from("<I", b, 8)
                e["uid"], = struct.unpack_from("<I", b, 16)
                e["gid"], = struct.unpack_from("<I", b, 24)
                kind = stat.S_IFMT(mode)
                e["type"] = {stat.S_IFLNK: "symlink", stat.S_IFCHR: "char",
                             stat.S_IFBLK: "block", stat.S_IFIFO: "fifo",
                             stat.S_IFSOCK: "socket", stat.S_IFDIR: "dir"
                             }.get(kind, "file")
            elif sig == b"SL" and b:
                i = 1
                while i + 2 <= len(b):
                    flags, n = b[i], b[i + 1]
                    text = b[i + 2:i + 2 + n]
                    if joined and parts:
                        parts[-1] = (flags, parts[-1][1] + text)
                    else:
                        parts.append((flags, text))
                    joined = flags & 1
                    i += 2 + n
            elif sig == b"TF" and b:
                size, i = (17, 1) if b[0] & 0x80 else (7, 1)
                read = long_time if size == 17 else short_time
                for bit, key in enumerate(("created", "modified", "accessed",
                                           "changed")):
                    if b[0] >> bit & 1:
                        when = read(b[i:i + size])
                        if when:
                            e[key] = when
                        i += size
            elif sig == b"CL" and len(b) >= 4:
                e["_moved"] = struct.unpack_from("<I", b, 0)[0] * tree.block
            elif sig == b"RE":
                e["_relocated"] = True
            elif sig == b"ZF" and len(b) >= 12 and b[:2] == b"pz":
                e["compressed"], = struct.unpack_from("<I", b, 4)
        if name:
            e["name"] = name.decode("utf-8", "replace").replace("/", ":")
        if parts:
            e["link_target"] = self._link(parts).encode(
                "utf-8", "surrogateescape").decode("utf-8", "replace")

    def _entry(self, at, rec, tree):
        flags, raw = rec[25], rec[33:33 + rec[32]]
        name = raw.decode("utf-16-be", "replace") if tree.joliet else \
            raw.decode("ascii", "replace")
        head, semi, version = name.rpartition(";")
        if semi and version.isdigit():
            name = head
        if not tree.joliet and name.endswith("."):
            name = name[:-1]
        start, size = self.extent(rec, tree)
        is_dir = bool(flags & DIRECTORY)
        e = {"name": name.replace("/", ":") or "<unnamed>", "oid": at, "is_dir": is_dir, "deleted": False,
             "type": "dir" if is_dir else "file",
             "size": 0 if is_dir else size,
             "created": None, "modified": short_time(rec[18:25]),
             "accessed": None, "changed": None,
             "extents": [(start, size, rec[26], rec[27])],
             "attributes": [w for bit, w in ((HIDDEN, "hidden"),
                                             (DIRECTORY, "directory"),
                                             (ASSOCIATED, "associated"))
                            if flags & bit],
             "id": "iso:%d" % at}
        if tree.rock:
            e["iso_name"] = raw.decode("ascii", "replace")
            self._rock(rec, tree, e)
        if flags & ASSOCIATED:
            e["name"] += " (associated file)"
        return e

    def _read_directory(self, start, size, tree):
        out, more = [], False
        for n, (at, rec) in enumerate(self._records(start, size)):
            if n < 2 and rec[32] == 1 and rec[33] < 2:
                continue                # itself and its parent
            if n >= MAX_ENTRIES:
                break
            if more and out:
                e = out[-1]
                e["extents"].append(self.extent(rec, tree) +
                                    (rec[26], rec[27]))
                e["size"] += e["extents"][-1][1]
                more = rec[25] & MORE
                continue
            e = self._entry(at, rec, tree)
            more = rec[25] & MORE and not e["is_dir"]
            if e.pop("_relocated", None):
                continue                # shown where it belongs instead
            moved = e.pop("_moved", None)
            if moved is not None:
                own = self.source.read_at(moved, 34)
                e.update(is_dir=True, type="dir", size=0, extents=[
                    (moved, self.extent(own, tree)[1]
                     if len(own) == 34 else 0, 0, 0)])
            if not e["is_dir"] and e.get("type") != "file":
                e["size"] = 0
            if "compressed" in e and e["size"]:
                e["stored_size"], e["size"] = e["size"], e.pop("compressed")
            else:
                e.pop("compressed", None)
            out.append(e)
        return out

    def _tree_at(self, node):
        """The tree whose root record is at `node`."""
        for session in self.sessions:
            for t in session:
                if t.root == node:
                    return t
        return None

    def _keep(self, entries, tree):
        """The entries, or those already read from the same records."""
        for e in entries:
            self._trees_of[e["oid"]] = tree
        return [self._known.setdefault(e["oid"], e) for e in entries]

    def _children(self, node):
        tree = self._tree_at(node)
        if tree is not None:
            rec = self.source.read_at(node, 34)
            start, size = self.extent(rec, tree)
            if not tree.sound:
                return []
        else:
            e = self._known.get(node)
            if e is None or not e["is_dir"]:
                return []
            tree = self._trees_of[node]
            start, size = e["extents"][0][:2]
        return self._keep(self._read_directory(start, size, tree), tree)

    def _walk(self, tree):
        """[(entry, path)] of a whole tree, folders before what is in them."""
        out, stack, seen = [], [(tree.root, "")], set()
        while stack and len(out) < MAX_ENTRIES:
            node, path = stack.pop()
            for e in self._children(node):
                here = path + "/" + e["name"]
                out.append((e, here))
                if e["is_dir"] and e["extents"][0][0] not in seen:
                    seen.add(e["extents"][0][0])
                    stack.append((e["oid"], here))
        return out

    # --- what only another tree lists -------------------------------------------

    def _others(self):
        """The folders this reader adds to the root."""
        if self._extra is not None:
            return self._extra
        self._extra = []
        trees = [(t, _t("iso.folder_names") % (
            "Joliet" if t.joliet else "ISO 9660"), False)
            for t in self.sessions[-1] if t is not self.tree and t.sound]
        count = len(self.sessions)
        for n in range(count - 1, 0, -1):
            session = self.sessions[n - 1]
            same = [t for t in session if t.joliet == self.tree.joliet
                    and t.sound] or [t for t in session if t.sound]
            for t in same[:1]:
                trees.append((t, _t("iso.folder_session") % n, True))
        boot = self._boot_images()
        if not trees and not boot:
            return self._extra
        seen, paths = set(), set()
        for e, path in self._walk(self.tree):
            paths.add(path)
            if not e["is_dir"]:
                seen.add(e["extents"][0][:2])
        for tree, name, earlier in trees:
            self._add_folder(tree, name, earlier, seen, paths)
        boot = [b for b in boot if b["extents"][0][0] not in
                {s for s, _ in seen}]
        if boot:
            node = self._boot
            self._made[node] = self._keep(boot, self.primary)
            self._folder(node, _t("iso.folder_boot"))
        return self._extra

    def _folder(self, node, name):
        e = {"name": name, "oid": node, "is_dir": True, "deleted": False,
             "type": "dir", "size": 0, "created": None, "modified": None,
             "accessed": None, "changed": None, "extents": [(0, 0, 0, 0)],
             "attributes": [], "virtual": True, "id": "iso:%d" % node}
        self._extra.append(e)

    def _add_folder(self, tree, name, earlier, seen, paths):
        walked = self._walk(tree)
        folders = {path: e for e, path in walked if e["is_dir"]}
        files, wanted, added, empty = [], {}, set(), 0
        still = set(paths)
        for e, path in walked:
            if e["is_dir"]:
                if not earlier or path in paths:
                    continue
                wanted[path] = e
            elif e["size"]:
                # The same data under another name is the same file.
                key = e["extents"][0][:2]
                if key in seen:
                    continue
                added.add(key)
                files.append((path, e))
            elif earlier:
                if path in paths:
                    continue
                files.append((path, e))
            else:
                empty += e["type"] == "file"    # no place to go by
                continue
            paths.add(path)
            up = path.rpartition("/")[0]
            while up and up not in wanted:
                wanted[up] = folders[up]
                up = up.rpartition("/")[0]
        seen |= added
        if not earlier:
            empty -= sum(1 for e, _path in self._walk(self.tree)
                         if e["type"] == "file" and not e["size"])
            if empty > 0:
                self._say(_t("iso.empty_only") % (empty, name), False)
        if not wanted and not files:
            return
        self._made[tree.root] = []
        for path in wanted:
            self._made[folders[path]["oid"]] = []
        for path, e in list(wanted.items()) + files:
            e["deleted"] = earlier and not (e["is_dir"] and path in still)
            up = path.rpartition("/")[0]
            self._made[folders[up]["oid"] if up else tree.root].append(e)
        self._folder(tree.root, name)

    def _boot_images(self):
        """What the disc starts a computer from (El Torito). It need not be a
        file of any tree."""
        if not self._boot:
            return []
        d = self.source.read_at(self._boot, SECTOR)
        if len(d) < 64 or d[0] != 1 or d[30:32] != b"\x55\xAA" or \
                sum(struct.unpack("<16H", d[:32])) & 0xFFFF:
            self._say(_t("iso.boot_damaged") % self._boot)
            return []
        out, platform = [], d[1]
        i = 32
        while i + 32 <= len(d) and len(out) < 32:
            head = d[i]
            if head in (0x90, 0x91):
                platform = d[i + 1]
            elif head in (0x88, 0x00) and d[i + 6:i + 12] != bytes(6):
                kind = d[i + 1] & 15
                count, start = struct.unpack_from("<HI", d, i + 6)
                size = FLOPPIES.get(kind, count * 512)
                out.append({
                    "name": "boot-%d-%s.img" % (len(out) + 1, {
                        0: "x86", 1: "ppc", 2: "mac", 0xEF: "efi"}.get(
                            platform, "%02x" % platform)),
                    "oid": self._boot + i, "is_dir": False, "deleted": False,
                    "type": "file", "size": size, "created": None,
                    "modified": None, "accessed": None, "changed": None,
                    "extents": [(start * SECTOR, size, 0, 0)],
                    "attributes": [], "boot_image": True,
                    "id": "iso:%d" % (self._boot + i)})
            elif head not in (0x44,):
                break
            i += 32
        return out

    # --- the reader's interface -------------------------------------------------

    def listdir(self, node=None, path="/"):
        node = node or 0
        if node == 0:
            extra = self._others()
            entries = self._children(self.tree.root) + extra
            self._known.update((e["oid"], e) for e in extra)
        elif node in self._made:
            entries = self._made[node]
        else:
            if node not in self._known and self._tree_at(node) is None:
                self.entry_by_node(node)
            entries = self._children(node)
        out = [dict(e, path=path.rstrip("/") + "/" + e["name"])
               for e in entries]
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        return out

    def entry_by_node(self, node):
        if node not in self._known:
            self._others()
            for session in self.sessions:
                for t in session:
                    if node in self._known:
                        break
                    if t.sound:
                        self._walk(t)
        e = self._known.get(node)
        return dict(e) if e else None

    def _full(self, entry):
        if "extents" in entry:
            return entry
        return self.entry_by_node(entry.get("oid")) or {}

    def runs(self, entry):
        e, out = self._full(entry), []
        if e.get("is_dir") or e.get("type", "file") != "file":
            return out
        block = self.block
        for start, size, unit, gap in e.get("extents", ()):
            unit = unit * block or size
            while size > 0:
                if self.size and start >= self.size:
                    unit = size         # none of it is here
                used = min(size, unit)
                length = -(-used // SECTOR) * SECTOR \
                    if size <= unit else used
                out.append({"offset": start, "length": length, "used": used,
                            "sparse": False})
                size -= used
                start += unit + gap * block
        return out

    def _pieces(self, entry):
        return [dict(r, length=r["used"]) for r in self.runs(entry)]

    def _stored(self, entry, off, length):
        pieces = self._pieces(entry)
        if self._elsewhere(pieces, off, length):
            raise ValueError(_t("iso.elsewhere"))
        return read_runs(self.source, pieces, off, length)

    def _elsewhere(self, pieces, off=0, length=None):
        """Whether some of a file is in a part of the disc that the image
        does not have (engine/cdsectors.py)."""
        absent, at = getattr(self.source, "absent", None), 0
        if absent is None:
            return False
        end = None if length is None else off + length
        for r in pieces:
            where, size = r["offset"], r["length"]
            a = max(off, at)
            b = at + size if end is None else min(end, at + size)
            if b > a and absent(where + a - at, b - a):
                return True
            at += size
        return False

    def _zisofs(self, e, off, length):
        """A file kept compressed, block by block, as Linux gives it."""
        head = self._stored(e, 0, 16)
        if len(head) < 16 or head[:8] != ZISOFS or not 15 <= head[13] <= 17:
            return None
        size, = struct.unpack_from("<I", head, 8)
        first, bits = head[12] * 4, head[13]
        out, end = bytearray(), min(off + length, size)
        for n in range(off >> bits, -(-end >> bits) if end > off else 0):
            a, b = struct.unpack("<II", self._stored(
                e, first + n * 4, 8).ljust(8, b"\0"))
            want = min(1 << bits, size - (n << bits))
            got = b""
            if b > a:
                try:
                    got = zlib.decompressobj().decompress(
                        self._stored(e, a, min(b - a, 2 << bits)), want)
                except zlib.error:
                    self._say(_t("iso.compressed_damaged") % e.get("oid", 0))
            got = got.ljust(want, b"\0")
            skip = max(0, off - (n << bits))
            out += got[skip:end - (n << bits)]
        return bytes(out)

    def read_range(self, entry, off, length, stream=""):
        if stream:
            raise UnsupportedStream(self.name, stream)
        e = self._full(entry)
        size = e.get("size") or 0
        length = min(length, max(0, size - off))
        if off < 0 or length <= 0 or e.get("is_dir"):
            return b""
        if e.get("stored_size"):
            got = self._zisofs(e, off, length)
            if got is not None:
                return got
        return self._stored(e, off, length)

    def read_file(self, entry, max_bytes=None, stream=""):
        size = self._full(entry).get("size") or 0
        return self.read_range(entry, 0, size if max_bytes is None
                               else min(size, max_bytes), stream)

    def slack(self, entry):
        runs = self.runs(entry)
        if not runs or runs[-1]["length"] == runs[-1]["used"]:
            return None
        r = runs[-1]
        return {"offset": r["offset"] + r["used"],
                "length": r["length"] - r["used"]}

    def stat(self, entry):
        e = self._full(entry)
        info = {"filesystem": self.name, "cluster_size": self.block}
        if not e.get("virtual") and e.get("oid"):
            info["record_offset"] = e["oid"]
        notes = []
        if not e.get("is_dir"):
            runs = self.runs(e)
            if runs:
                info["runs"], info["slack"] = runs, self.slack(e)
                if self.size and any(r["offset"] + r["used"] > self.size
                                     for r in runs):
                    notes.append(_t("iso.past_end"))
                elif self._elsewhere(self._pieces(e)):
                    notes.append(_t("iso.elsewhere"))
        if e.get("stored_size"):
            notes.append(_t("iso.compressed") % e["stored_size"])
        if e.get("boot_image"):
            notes.append(_t("iso.boot_image"))
        if e.get("virtual"):
            notes.append(_t("iso.folder_note"))
        if e.get("deleted") and not e.get("virtual"):
            info["recovery"] = _t("iso.earlier")
        for key in ("mode", "uid", "gid", "links", "link_target", "iso_name"):
            if e.get(key) is not None:
                info[key] = e[key]
        if notes:
            info["note"] = " ".join(notes)
        return info

    def label(self):
        return self.tree.label or self.primary.label or None

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        p = self.primary
        return {
            "type": self.name, "label": self.label(),
            "cluster_size": self.block, "total_blocks": p.blocks,
            "names": "Rock Ridge" if self.tree.rock else
            "Joliet" if self.tree.joliet else "ISO 9660",
            "sessions": len(self.sessions),
            "system": p.system, "publisher": p.publisher,
            "preparer": p.preparer, "application": p.application,
            "created": p.created, "modified": p.modified,
            "findings": list(self.findings),
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        out = [(0, FIRST * SECTOR)]
        for session in self.sessions:
            for t in session:
                out.append((t.sector * SECTOR, (t.sector + 1) * SECTOR))
                out.extend((at, at + size) for at, size in t.tables)
                rec = self.source.read_at(t.root, 34)
                if t.sound:
                    at, size = self.extent(rec, t)
                    out.append((at, at + size))
                    for e, _path in self._walk(t):
                        if e["is_dir"]:
                            at, size = e["extents"][0][:2]
                            out.append((at, at + size))
                        out.extend((r["offset"], r["offset"] + r["length"])
                                   for r in self.runs(e))
        for e in self._boot_images():
            out.extend((r["offset"], r["offset"] + r["length"])
                       for r in self.runs(e))
        return out
