import bisect
import datetime
import struct

REGF = b"regf"
HBIN = b"hbin"
BASE_BLOCK = 4096

REG_TYPES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY",
    4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK",
    7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST", 9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}

INLINE_LIMIT = 2048

def filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def _u16(b, o): return struct.unpack_from("<H", b, o)[0]
def _u32(b, o): return struct.unpack_from("<I", b, o)[0]
def _i32(b, o): return struct.unpack_from("<i", b, o)[0]
def _u64(b, o): return struct.unpack_from("<Q", b, o)[0]

def _name(raw, compressed):
    try:
        if compressed:
            return raw.decode("latin-1")
        return raw.decode("utf-16-le", "replace")
    except Exception:
        return raw.decode("latin-1", "replace")

def _year(v):
    """The year of a Windows time."""
    return 1601 + v // 315569520000000

def _readable(raw, compressed):
    return all(c >= " " for c in _name(raw, compressed))

class Hive:

    def __init__(self, data, name="", root_offset=None, missing=None,
                 volatile=None, volatile_missing=None, root_source=None):
        """`missing`: offsets (relative to the first bin, as cell offsets
        are) of 4 KB pages whose bytes are not known, as for a hive read
        from a memory image; a cell touching one is not read. With
        `root_offset` the hive is read without its base block (one not
        captured), from that root key."""
        self.data = data
        self.name = name
        self.missing = set(missing or ())
        # A hive held in memory also has volatile storage: cells whose
        # offset has bit 31 set, in a space of their own.
        self.volatile = volatile
        self.volatile_missing = set(volatile_missing or ())
        self.valid = data[:4] == REGF
        self.findings = []
        self.lost = {}          # key offset -> what of it could not be read
        if not self.valid and root_offset is not None:
            self.valid = True
            self.seq1 = self.seq2 = None
            self.modified = None
            self.major = self.minor = None
            self.root_offset = root_offset
            self.hive_bins_size = 0
            self.dirty = False
            self.embedded_name = None
            self.findings.append(
                "The hive's base block (its file header) was not captured; "
                "its keys are read from the root key %s." % (
                    "found by its root-key flag (the only key in the "
                    "captured hive marked as the root)"
                    if root_source == "flag" else "the kernel records"))
            return
        if not self.valid:
            return
        if len(data) < BASE_BLOCK:
            self.findings.append(
                "Hive is cut short inside its base block (%d of %d bytes), "
                "so it holds no keys to read." % (len(data), BASE_BLOCK))
        head = data[:48].ljust(48, b"\x00")
        self.seq1 = _u32(head, 4)
        self.seq2 = _u32(head, 8)
        self.modified = filetime(_u64(head, 12))
        self.major = _u32(head, 20)
        self.minor = _u32(head, 24)
        self.root_offset = _u32(head, 36)
        self.hive_bins_size = _u32(head, 40)
        self.dirty = self.seq1 != self.seq2
        if self.dirty:
            self.findings.append(
                "Hive was not cleanly unmounted (sequence %d/%d). The .LOG "
                "files hold changes not present here." % (self.seq1, self.seq2))
        self.embedded_name = self._embedded_name()

    def _embedded_name(self):
        raw = self.data[48:48 + 64]
        try:
            s = raw.decode("utf-16-le", "ignore").split("\x00")[0]
            return s or None
        except Exception:
            return None

    def cell(self, offset):
        if offset & 0x80000000:
            return self._volatile_cell(offset & 0x7FFFFFFF)
        pos = BASE_BLOCK + offset
        if pos < BASE_BLOCK or pos + 4 > len(self.data):
            return None
        if self.missing and (offset & ~0xFFF) in self.missing:
            return None
        size = _i32(self.data, pos)
        if size == 0:
            return None
        length = abs(size)
        if pos + length > len(self.data):
            return None
        if self.missing and any(
                p in self.missing
                for p in range(offset & ~0xFFF, offset + length, 0x1000)):
            return None
        return self.data[pos + 4:pos + length]

    def _volatile_cell(self, offset):
        data, gone = self.volatile, self.volatile_missing
        if not data or offset + 4 > len(data) or (offset & ~0xFFF) in gone:
            return None
        size = _i32(data, offset)
        length = abs(size)
        if size == 0 or offset + length > len(data) or any(
                p in gone for p in range(offset & ~0xFFF, offset + length,
                                         0x1000)):
            return None
        return data[offset + 4:offset + length]

    def key(self, offset, deleted=False):
        b = self.cell(offset)
        if not b or len(b) < 74 or b[:2] != b"nk":
            return None
        flags = _u16(b, 2)
        name_len = _u16(b, 72)
        raw = b[76:76 + name_len]
        if len(raw) < name_len:
            return None
        return {
            "offset": offset,
            "name": _name(raw, flags & 0x20),
            "flags": flags,
            "root": bool(flags & 0x04),
            "modified": filetime(_u64(b, 4)),
            "parent": _u32(b, 16),
            "subkey_count": _u32(b, 20),
            "subkeys": _u32(b, 28),
            "volatile_subkey_count": _u32(b, 24),
            "volatile_subkeys": _u32(b, 32),
            "volatile": bool(offset & 0x80000000),
            "value_count": _u32(b, 36),
            "values": _u32(b, 40),
            "classname_offset": _u32(b, 48),
            "deleted": deleted,
        }

    def root(self):
        return self.key(self.root_offset)

    def _note_lost(self, key, what, got, listed):
        """Keep that a key holds fewer things than it says. Not for a hive
        from memory, where pages that were not captured are told apart, nor
        for a deleted key, whose lists are expected to be gone."""
        if got < listed and not self.missing and self.volatile is None \
                and not key.get("deleted"):
            self.lost[(key["offset"], what)] = (key["name"], listed - got,
                                                listed)

    def lost_note(self):
        """One sentence on the keys and values that are damaged, or None."""
        lost = sorted(dict(self.lost).items())
        if not lost:
            return None
        some = "; ".join("%d of the %d %s of \"%s\"" % (n, of, what, name)
                         for (_at, what), (name, n, of) in lost[:3])
        return ("Part of this hive is damaged, so not everything in it is "
                "shown: %s%s could not be read." % (
                    some, "" if len(lost) <= 3 else
                    ", and some in %d more places," % (len(lost) - 3)))

    def subkeys(self, key):
        if not key:
            return []
        out = []
        if key["subkey_count"]:
            self._walk_list(key["subkeys"], out, set())
            if len(out) < key["subkey_count"]:
                self._note_lost(key, "subkeys", len(out), key["subkey_count"])
        listed = len(out)
        if self.volatile is not None and key["volatile_subkey_count"]:
            self._walk_list(key["volatile_subkeys"], out, set())
        if not out:
            return []
        keys = []
        for off in out:
            k = self.key(off)
            if k:
                keys.append(k)
        if len(keys) < listed:
            self._note_lost(key, "subkeys", len(keys),
                            max(listed, key["subkey_count"]))
        keys.sort(key=lambda k: k["name"].lower())
        return keys

    def _walk_list(self, offset, out, seen, depth=0):
        if offset in (0, 0xFFFFFFFF) or offset in seen or depth > 16:
            return
        seen.add(offset)
        b = self.cell(offset)
        if not b or len(b) < 4:
            return
        sig, count = b[:2], _u16(b, 2)
        if sig in (b"lf", b"lh"):
            for i in range(count):
                p = 4 + i * 8
                if p + 4 <= len(b):
                    out.append(_u32(b, p))
        elif sig == b"li":
            for i in range(count):
                p = 4 + i * 4
                if p + 4 <= len(b):
                    out.append(_u32(b, p))
        elif sig == b"ri":
            for i in range(count):
                p = 4 + i * 4
                if p + 4 <= len(b):
                    self._walk_list(_u32(b, p), out, seen, depth + 1)

    def values(self, key, inline=True):
        if not key or key["value_count"] == 0:
            return []
        lst = self.cell(key["values"])
        if not lst:
            self._note_lost(key, "values", 0, key["value_count"])
            return []
        out = []
        for i in range(key["value_count"]):
            p = i * 4
            if p + 4 > len(lst):
                break
            v = self.value(_u32(lst, p), inline=inline)
            if v:
                out.append(v)
        self._note_lost(key, "values",
                        sum(1 for v in out if not v.get("unread")),
                        key["value_count"])
        return out

    def value(self, offset, deleted=False, inline=True):
        b = self.cell(offset)
        if not b or len(b) < 20 or b[:2] != b"vk":
            return None
        name_len = _u16(b, 2)
        data_len = _u32(b, 4)
        data_off = _u32(b, 8)
        vtype = _u32(b, 12)
        flags = _u16(b, 16)
        name = _name(b[20:20 + name_len], flags & 0x01) if name_len else "(Default)"

        resident = bool(data_len & 0x80000000)
        size = data_len & 0x7FFFFFFF
        unread = False
        if resident:
            raw = struct.pack("<I", data_off)[:min(size, 4)]
        else:
            raw = self._value_data(data_off, size)
            # Data that could not be read is not shown as empty data.
            unread = bool(size) and len(raw) < size

        v = {
            "offset": offset, "name": name, "type": REG_TYPES.get(vtype, "0x%X" % vtype),
            "type_id": vtype, "size": size, "deleted": deleted,
            "resident": resident, "data_offset": None if resident else data_off,
        }
        if unread:
            v["unread"] = True
        if inline and unread:
            v["value"] = None
        elif inline and size <= INLINE_LIMIT:
            v["value"] = self.decode(vtype, raw)
        elif inline:
            v["value"] = None
            v["truncated"] = True
        return v

    BIG_DATA_LIMIT = 16344

    def value_bytes(self, vk_offset):
        b = self.cell(vk_offset)
        if not b or len(b) < 20 or b[:2] != b"vk":
            return b""
        data_len = _u32(b, 4)
        data_off = _u32(b, 8)
        if data_len & 0x80000000:
            size = data_len & 0x7FFFFFFF
            return struct.pack("<I", data_off)[:min(size, 4)]
        return self._value_data(data_off, data_len & 0x7FFFFFFF)

    def _value_data(self, offset, size):
        cell = self.cell(offset)
        if not cell:
            return b""
        if size > self.BIG_DATA_LIMIT and cell[:2] == b"db":
            if len(cell) < 8:
                return b""
            count = _u16(cell, 2)
            list_off = _u32(cell, 4)
            seglist = self.cell(list_off) or b""
            out = bytearray()
            for i in range(count):
                if (i + 1) * 4 > len(seglist):
                    break
                seg = self.cell(_u32(seglist, i * 4))
                if seg is None:
                    break
                out += seg[:self.BIG_DATA_LIMIT]
                if len(out) >= size:
                    break
            return bytes(out[:size])
        return cell[:size]

    @staticmethod
    def decode(vtype, raw):
        try:
            if vtype in (1, 2, 6):
                return raw.decode("utf-16-le", "replace").split("\x00")[0]
            if vtype == 7:
                s = raw.decode("utf-16-le", "replace")
                return [x for x in s.split("\x00") if x]
            if vtype == 4:
                return struct.unpack("<I", raw[:4].ljust(4, b"\x00"))[0]
            if vtype == 5:
                return struct.unpack(">I", raw[:4].ljust(4, b"\x00"))[0]
            if vtype == 11:
                return struct.unpack("<Q", raw[:8].ljust(8, b"\x00"))[0]
        except Exception:
            pass
        return " ".join("%02X" % c for c in raw[:64]) + (" …" if len(raw) > 64 else "")

    def open_path(self, path):
        k = self.root()
        if not path or path in ("\\", "/"):
            return k
        for part in path.replace("/", "\\").strip("\\").split("\\"):
            if not part:
                continue
            nxt = None
            for s in self.subkeys(k):
                if s["name"].lower() == part.lower():
                    nxt = s
                    break
            if not nxt:
                return None
            k = nxt
        return k

    def carve_deleted(self, limit=20000):
        """The keys and values in the hive's free cells. Windows joins a
        cell it frees to the free ones beside it, so what is left of a key
        is as often inside a free cell as at its start. `more` is true when
        there are more than `limit`."""
        keys, values, taken = [], [], []
        more = False
        for cur, length, free in self._cells():
            if not free:
                taken.append((cur - BASE_BLOCK, length))
                continue
            for at in () if more else self._records_in(cur, length):
                if len(keys) + len(values) >= limit:
                    more = True
                    break
                rel = at - BASE_BLOCK
                if self.data[at + 4:at + 6] == b"nk":
                    k = self.key(rel, deleted=True)
                    if k and k["name"]:
                        keys.append(k)
                else:
                    v = self.value(rel, deleted=True)
                    if v:
                        values.append(v)
        self._drop_reused(values, taken)
        return {"keys": keys, "values": values, "more": more}

    def _cells(self):
        """(position in the file, length, whether it is free) of each cell,
        in order."""
        pos = BASE_BLOCK
        declared = BASE_BLOCK + self.hive_bins_size if self.hive_bins_size else 0
        end = min(len(self.data), declared or len(self.data))
        while pos + 32 <= end:
            if self.data[pos:pos + 4] != HBIN:
                pos += 4096
                continue
            bin_size = _u32(self.data, pos + 8)
            if bin_size < 4096 or pos + bin_size > end:
                bin_size = 4096
            cur = pos + 32
            stop = min(pos + bin_size, end)   # a hive cut short mid-bin
            while cur + 4 <= stop:
                size = _i32(self.data, cur)
                length = abs(size)
                if length < 8 or cur + length > stop:
                    break
                yield cur, length, size > 0
                cur += length
            pos += bin_size

    def _records_in(self, start, length):
        """Where the free cell at `start` holds a key or a value: at its own
        start, and at that of each cell that was joined to it."""
        end = start + length
        at = start
        while at + 8 <= end:
            if at == start:
                if self.data[at + 4:at + 6] in (b"nk", b"vk"):
                    yield at
            elif self._was_record(at, end):
                yield at
            found = [n for n in (self.data.find(sig, at + 5, end)
                                 for sig in (b"nk", b"vk")) if n >= 0]
            if not found:
                return
            # Cells start at multiples of eight.
            at = max(at + 8, (min(found) - 4 + 7) & ~7)

    def _was_record(self, at, end):
        """Whether the bytes inside a free cell at `at` are a cell that held
        a key or a value, and not two letters of something else."""
        size = abs(_i32(self.data, at))
        if size % 8 or size < 24 or at + size > end:
            return False
        b = self.data[at + 4:at + size]
        if b[:2] == b"nk":
            if len(b) < 76:
                return False
            name_len = _u16(b, 72)
            when = _u64(b, 4)
            return 0 < name_len <= min(512, len(b) - 76) \
                and _readable(b[76:76 + name_len], _u16(b, 2) & 0x20) \
                and 1980 <= _year(when) < 2100 \
                and _u32(b, 16) < len(self.data) \
                and _u32(b, 20) < 0x1000000 and _u32(b, 36) < 0x1000000
        if b[:2] == b"vk":
            name_len = _u16(b, 2)
            count = _u32(b, 4)
            return name_len <= len(b) - 20 \
                and _readable(b[20:20 + name_len], _u16(b, 16) & 1) and (
                count & 0x7FFFFFFF <= 4 if count & 0x80000000 else
                count < len(self.data)
                and (not count or _u32(b, 8) < len(self.data)))
        return False

    def _drop_reused(self, values, taken):
        """Take back the content of deleted values whose data cell has been
        given to something else since: it is not theirs."""
        starts = [s for s, _n in taken]
        for v in values:
            at = v["data_offset"]
            if v["resident"] or not v["size"] or at is None:
                continue
            i = bisect.bisect_right(starts, at) - 1
            if i >= 0 and at < taken[i][0] + taken[i][1]:
                v["value"] = None
                v["reused"] = True
                v.pop("truncated", None)
                v.pop("unread", None)

    def info(self):
        return {
            "type": "regf", "name": self.name,
            "embedded_name": self.embedded_name,
            "version": "%d.%d" % (self.major, self.minor)
            if self.major is not None else "?",
            "modified": self.modified,
            "sequence": [self.seq1, self.seq2],
            "dirty": self.dirty,
            "size": len(self.data),
            "findings": self.findings,
            "lost": self.lost_note(),
        }

def open_hive(data, name=""):
    h = Hive(data, name)
    return h if h.valid else None

WELL_KNOWN = [
    ("ntuser.dat", "NTUSER.DAT", "Per-user settings: typed paths, run MRU, "
                                 "mounted devices, recent documents."),
    ("usrclass.dat", "UsrClass.DAT", "Per-user class registrations, including "
                                     "shellbags."),
    ("system", "SYSTEM", "Services, mounted devices, USB history, time zone, "
                         "computer name."),
    ("software", "SOFTWARE", "Installed software, OS build, network profiles, "
                             "autostart entries."),
    ("sam", "SAM", "Local accounts, RIDs, login counts, last login."),
    ("security", "SECURITY", "Local security policy."),
    ("default", "DEFAULT", "Default user profile."),
    ("amcache.hve", "Amcache.hve", "Executed and installed program metadata."),
]

def classify(path):
    low = (path or "").replace("/", "\\").lower()
    base = low.rsplit("\\", 1)[-1]
    for needle, label, why in WELL_KNOWN:
        if base == needle:
            return {"label": label, "why": why}
    return None
