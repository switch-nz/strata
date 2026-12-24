"""Builds small ZFS pools in memory, so the reader is tested without a real
one. Only what the reader looks at is filled in."""

import hashlib
import hmac
import re
import struct
import zlib

from engine.crypto import ctr
from engine.crypto.aes import AES
from engine.fs import zfsdraid

SIZE = 8 << 20
START, LABEL, TXG, SECTOR = 4 << 20, 256 << 10, 50, 512
NAME, GUID = "tank", 0x1122334455667788
WHEN = 1700000000
CONTENT = {
    "plain": b"".join(b"line %06d\n" % i for i in range(1000)),
    "large": b"".join(b"%07d\n" % i for i in range(60000)),
    "tiny": b"kept in the pointer",
}
ATTRS = [("ATIME", 16), ("MTIME", 16), ("CTIME", 16), ("CRTIME", 16),
         ("GEN", 8), ("MODE", 8), ("SIZE", 8), ("PARENT", 8), ("LINKS", 8),
         ("XATTR", 8), ("RDEV", 8), ("FLAGS", 8), ("UID", 8), ("GID", 8),
         ("SYMLINK", 0), ("DXATTR", 0), ("DACL_COUNT", 8),
         ("DACL_ACES", 0)]
# The owner everything, a user of another domain no writing, a group reading in
# what is made inside, and an audit of everyone, which has a number all the same.
ACL = struct.pack("<HHIHHIIIHHIIIHHIQ", 0, 0x1000, 0x1F01FF, 1, 0, 2, 1001, 1,
                  0, 0x43, 0x1200A9, 545, 0, 2, 0x4020, 0x10000, 0)
BASE = [5, 6, 4, 12, 13, 7, 11, 0, 1, 2, 3, 8]
LAYOUTS = {2: BASE, 3: BASE + [14], 4: BASE + [9], 5: [16, 17, 15]}


def fletcher4(data):
    a = b = c = d = 0
    for w in struct.unpack("<%dI" % (len(data) // 4), data):
        a += w
        b += a
        c += b
        d += c
    return [x & (1 << 64) - 1 for x in (a, b, c, d)]


def pad(data, n):
    return data + bytes(-len(data) % n)


# --- names and values ------------------------------------------------------------

def nvlist(values):
    def text(s):
        s = s if isinstance(s, bytes) else s.encode()
        return struct.pack(">I", len(s)) + pad(s, 4)

    def body(values):
        out = struct.pack(">II", 0, 1)
        for name, v in values.items():
            count = 1
            if isinstance(v, bool):
                kind, raw = 21, struct.pack(">I", v)
            elif isinstance(v, int):
                kind, raw = 8, struct.pack(">Q", v)
            elif isinstance(v, str):
                kind, raw = 9, text(v)
            elif isinstance(v, bytes):
                kind, raw, count = 10, pad(v, 4), len(v)
            elif isinstance(v, dict):
                kind, raw = 19, body(v)
            else:
                kind, count = 20, len(v)
                raw = b"".join(body(x) for x in v)
            pair = text(name) + struct.pack(">II", kind, count) + raw
            out += struct.pack(">II", len(pair) + 8, 0) + pair
        return out + bytes(8)
    return b"\x01\x01\0\0" + body(values)


def micro(values, size=512):
    out = struct.pack("<QQ", 1 << 63 | 3, 1) + bytes(48)
    for name, v in values.items():
        out += struct.pack("<QIH50s", v, 0, 0, name.encode())
    return pad(out, size)


def fat(values, size=4096):
    """A table in two leaves. A list is of 16-bit numbers."""
    rows = list(values.items())
    head = bytearray(size)
    struct.pack_into("<QQQQQQQQQ", head, 0, 1 << 63 | 1, 0x2F52AB2AB, 0, 0, 1,
                     0, 0, 3, 2)
    struct.pack_into("<2Q", head, size // 2, 1, 2)
    out = bytes(head)
    for part in (rows[::2], rows[1::2]):
        leaf = bytearray(size)
        struct.pack_into("<QQQI", leaf, 0, 1 << 63, 0, 0, 0x2AB1EAF)
        at, start = 0, 48 + size // 16

        def chain(data):
            nonlocal at
            first, n = at, max(1, -(-len(data) // 21))
            for i in range(n):
                p = start + at * 24
                leaf[p] = 251
                piece = data[i * 21:i * 21 + 21]
                leaf[p + 1:p + 1 + len(piece)] = piece
                struct.pack_into("<H", leaf, p + 22,
                                 at + 1 if i + 1 < n else 0xFFFF)
                at += 1
            return first
        for name, v in part:
            name = name.encode() + b"\0"
            width = 8
            if isinstance(v, bytes):
                width, count, raw = 1, len(v), v
            elif isinstance(v, list):
                width, count = 2, len(v)
                raw = struct.pack(">%dH" % count, *v)
            else:
                count, raw = 1, struct.pack(">Q", v)
            n, val = chain(name), chain(raw)
            struct.pack_into("<BBHHHHHIQ", leaf, start + at * 24, 252, width,
                             0xFFFF, n, len(name), val, count, 0, 0)
            at += 1
        out += bytes(leaf)
    return out


# --- the pool ---------------------------------------------------------------------

def lz4(data):
    """Packs a block as ZFS does, with only runs of zeros made shorter."""
    def more(n):
        return b"\xff" * ((n - 15) // 255) + bytes([(n - 15) % 255]) \
            if n >= 15 else b""

    out, at = b"", 0
    for m in re.finditer(rb"\0{12,}", data[:-12]):
        plain, run = data[at:m.start() + 1], m.end() - m.start() - 5
        out += bytes([min(len(plain), 15) << 4 | min(run, 15)]) + more(
            len(plain)) + plain + b"\1\0" + more(run)
        at = m.end()
    plain = data[at:]
    out += bytes([min(len(plain), 15) << 4]) + more(len(plain)) + plain
    return struct.pack(">I", len(out)) + out


class Lock(object):
    """The key of an encrypted dataset, and what it does to a block. This is
    done here a block of the cipher at a time."""

    KINDS = {3: (16, "ccm"), 5: (32, "ccm"), 8: (32, "gcm")}
    # Those of what is used here that are encrypted.
    ENCRYPTED = (10, 19, 20, 23, 44, 45, 46, 47)

    def __init__(self, suite, form, secret, rounds=1000):
        self.suite, self.form, self.rounds = suite, form, rounds
        self.length, self.mode = self.KINDS[suite]
        self.master = bytes(range(7, 7 + self.length))
        self.wrapping = secret if form < 3 else hashlib.pbkdf2_hmac(
            "sha1", secret, struct.pack("<Q", 0x5A17), rounds, 32)

    def _stream(self, key, iv, data):
        cipher, out = AES(key), b""
        for i in range(-(-len(data) // 16)):
            out += cipher.encrypt_block(
                iv + struct.pack(">I", i + 2) if self.mode == "gcm" else
                b"\2" + iv + (i + 1).to_bytes(3, "big"))
        return bytes(a ^ b for a, b in zip(data, out))

    def record(self):
        """The pool's record of it."""
        iv, plain = b"iv of the key"[:12], self.master + bytes(range(64))
        guid = 0xFEED
        extra = struct.pack("<3Q", guid, self.suite, 1)
        body = self._stream(self.wrapping, iv, plain)
        if self.mode == "gcm":
            mac = ctr.gcm_tag(self.wrapping, iv, body, extra)
        else:
            cipher = AES(self.wrapping)
            mac = bytes(16)
            for part in (b"\x7a" + iv + len(plain).to_bytes(3, "big"),
                         pad(struct.pack(">H", 24) + extra, 16),
                         pad(plain, 16)):
                for i in range(0, len(part), 16):
                    mac = cipher.encrypt_block(bytes(
                        a ^ b for a, b in zip(mac, part[i:i + 16])))
            mac = bytes(a ^ b for a, b in zip(mac, cipher.encrypt_block(
                b"\2" + iv + bytes(3))))
        out = {"DSL_CRYPTO_SUITE": self.suite, "DSL_CRYPTO_GUID": guid,
               "DSL_CRYPTO_IV": iv, "DSL_CRYPTO_MAC": mac,
               "DSL_CRYPTO_MASTER_KEY_1": body[:self.length].ljust(
                   32, b"\0"),
               "DSL_CRYPTO_HMAC_KEY_1": body[self.length:],
               "DSL_CRYPTO_ROOT_DDOBJ": 12, "DSL_CRYPTO_VERSION": 1,
               "keyformat": self.form}
        if self.form == 3:
            out.update(pbkdf2salt=0x5A17, pbkdf2iters=self.rounds)
        return out

    def block(self, raw, kind, number):
        """(encrypted, salt, iv)"""
        salt = struct.pack("<Q", 77 + number % 2)
        iv = struct.pack("<QI", number * 0x9E3779B97F4A7C15 % (1 << 64),
                         number)
        first = hmac.new(b"", self.master, hashlib.sha512).digest()
        key = hmac.new(first, salt + b"\1", hashlib.sha512).digest()[
            :self.length]
        if kind != 10:
            return self._stream(key, iv, raw), salt, iv
        # Only what is beside each object, which are of 512 bytes here.
        spans = []
        for at in range(0, len(raw), 512):
            if raw[at] and raw[at + 4] == 44:
                spans.append((at + 64 + 128 * raw[at + 3],
                              at + (384 if raw[at + 7] & 4 else 512)))
        body = self._stream(key, iv, b"".join(raw[a:b] for a, b in spans))
        out = bytearray(raw)
        for a, b in spans:
            out[a:b], body = body[:b - a], body[b - a:]
        return bytes(out), salt, iv


class Image(object):
    lock = None                         # while a dataset with one is made

    def __init__(self, device=0, checksum=7, ashift=9):
        self.checksum, self.ashift = checksum, ashift
        self.data = bytearray(SIZE)
        self.next = START + 4096
        self.device = device
        self.used = []
        self.written = {}
        self.sides = [(self.data, 9)]   # the devices, and their numbers

    def store(self, raw):
        at = self.next
        self.data[at:at + len(raw)] = raw
        self.next = at + len(raw)
        self.used.append((at, len(raw)))
        return at - START

    def pointer(self, data, kind, level=0, how=None, checksum=None,
                pieces=False, copies=1, device=None):
        """Stores a block and returns the pointer to it. `how` is (method,
        packed content)."""
        if not any(data) and not level:
            return bytes(128)
        # What did not change between two states is not written again.
        key = data, kind, level, how, checksum, pieces, copies, device
        key = key, self.lock
        if key not in self.written:
            self.written[key] = self._pointer(*key[0])
        return self.written[key]

    def _pointer(self, data, kind, level, how, checksum, pieces, copies,
                 device):
        lock, shut = self.lock, None
        if lock and kind == 10:
            how = None
        method, raw = (15, lz4(data)) if how == "lz4" else how or (2, data)
        checksum = checksum or self.checksum
        if self.checksum == 2:
            checksum = 2
        raw = pad(raw, SECTOR)
        if lock and not level and kind in lock.ENCRYPTED:
            raw, *shut = lock.block(raw, kind, len(self.written) + 1)
        s = fletcher4(raw) if checksum == 7 else list(struct.unpack(
            ">4Q", hashlib.sha256(raw).digest())) if checksum == 8 \
            else [1, 2, 3, 4]
        if lock and kind != 11:
            # Half the checksum, and a signature that is not checked.
            s = [s[0] ^ s[2], s[1] ^ s[3]] if checksum == 7 else s[:2]
            s += [0xBAD, 0xBAD]
        words = [0] * 16
        for i in range(copies):
            if pieces:
                cut, self.lock = len(raw) // 1024 * 512, None
                head = b"".join(self.pointer(x, kind) for x in (
                    raw[:cut], raw[cut:])) + bytes(128 + 88)
                self.lock = lock
                at = self.store(head + struct.pack(
                    "<5Q", 0x0210DA7AB10C7A11, 0, 0, 0, 0))
            else:
                at = self.store(raw)
            words[i * 2] = (self.device if device is None else device) << 32 \
                | len(raw) // 512
            words[i * 2 + 1] = at // 512 | bool(pieces) << 63
        words[6] = (len(data) // 512 - 1 | len(raw) // 512 - 1 << 16 |
                    method << 32 | checksum << 40 | kind << 48 |
                    level << 56 | 1 << 63)
        words[10], words[11] = TXG, 1
        if lock:
            words[6] |= 1 << 61
        if shut:
            words[4], = struct.unpack("<Q", shut[0])
            words[5], high = struct.unpack("<QI", shut[1])
            words[11] |= high << 32
        words[12:16] = s
        return struct.pack("<16Q", *words)

    @staticmethod
    def kept(data, kind, size):
        """A pointer with the content in it."""
        raw = zlib.compress(data.ljust(size, b"\0"))
        assert len(raw) <= 112
        raw = raw.ljust(112, b"\0")
        prop = (size - 1 | 111 << 25 | 11 << 32 | 1 << 39 | kind << 48 |
                1 << 63)
        return raw[:48] + struct.pack("<Q", prop) + raw[48:72] + \
            struct.pack("<Q", TXG) + raw[72:112]

    def dnode(self, kind, data=b"", block=512, bonus=b"", bonus_kind=0,
              spill=None, pointers=None, flags=1, **how):
        blocks = [data[i:i + block].ljust(block, b"\0")
                  for i in range(0, len(data), block)]
        if pointers is None:
            pointers = [self.pointer(b, kind, **how) for b in blocks]
        last, levels = max(0, len(pointers) - 1), 1
        if len(pointers) > 1:
            levels = 2
            pointers = [self.pointer(b"".join(pointers[i:i + 32]).ljust(
                4096, b"\0"), kind, 1) for i in range(0, len(pointers), 32)]
        top = (pointers or [bytes(128)])
        out = struct.pack("<8BHHB3xQQ", kind, 12, levels, len(top),
                          bonus_kind, 0, 0, flags | (4 if spill else 0),
                          block // 512, len(bonus), 0, last, 0).ljust(64,
                                                                      b"\0")
        out = (out + b"".join(top) + bonus).ljust(384 if spill else 512,
                                                   b"\0") + (spill or b"")
        assert len(out) == 512, len(out)
        return out

    def objects(self, kind, dnodes, log=bytes(128)):
        """The pointer to a set of objects."""
        raw = b"".join(dnodes.get(i, bytes(512))
                       for i in range(max(dnodes) + 1))
        meta = self.dnode(10, raw, 16384, how="lz4")
        return self.pointer(pad(meta + bytes(16) + log + bytes(48) +
                                struct.pack("<Q", kind), 1024), 11,
                            how="lz4")

    def finish(self, root, state=1, tree=None, children=1, txgs=(TXG,),
               earlier=None):
        label = bytearray(LABEL)
        for data, guid in self.sides:
            config = nvlist({
                "version": 5000, "name": NAME, "state": state, "txg": TXG,
                "pool_guid": GUID, "hostid": 0x1234, "hostname": "lab",
                "top_guid": 7, "guid": guid, "vdev_children": children,
                "vdev_tree": tree or {
                    "type": "mirror", "id": self.device, "guid": 7,
                    "ashift": self.ashift, "asize": SIZE - START - 2 * LABEL,
                    "children": [{"type": "disk", "id": i, "guid": 8 + i,
                                  "path": "/dev/sd%d1" % i} for i in (0, 1)]}})
            first = config.ljust((112 << 10) - 40, b"\0") + struct.pack(
                "<Q", 0x0210DA7AB10C7A11)
            roots = dict(earlier or {})
            roots[TXG] = root
            for at in (0, LABEL, SIZE - 2 * LABEL, SIZE - LABEL):
                h = hashlib.sha256(first + struct.pack(
                    "<4Q", at + (16 << 10), 0, 0, 0))
                label[16 << 10:128 << 10] = first + struct.pack(
                    "<4Q", *struct.unpack(">4Q", h.digest()))
                data[at:at + LABEL] = label
                for txg in sorted(set(txgs) | set(roots)):
                    slot = 1 << max(10, self.ashift)
                    where = at + (128 << 10) + txg * slot % (128 << 10)
                    ub = struct.pack("<5Q", 0xBAB10C, 5000, txg, 0,
                                     WHEN + txg - TXG) + roots.get(
                        txg, bytes(24) + b"\1" * 104)
                    ub = ub.ljust(slot - 40, b"\0") + struct.pack(
                        "<Q", 0x0210DA7AB10C7A11)
                    h = hashlib.sha256(ub + struct.pack("<4Q", where, 0, 0, 0))
                    data[where:where + slot] = ub + struct.pack(
                        "<4Q", *struct.unpack(">4Q", h.digest()))
        out = [bytes(data) for data, _ in self.sides]
        return out if len(out) > 1 else out[0]


def attributes(kind, mode, size, xattr=0, link=None, uid=1000, parent=34,
               flags=0, later=0, born=0):
    when = [struct.pack("<QQ", WHEN + i + (0, later, later, born)[i],
                        123456789) for i in range(4)]
    values = {"MODE": kind << 12 | mode, "SIZE": size, "GEN": 5, "UID": uid,
              "GID": 100, "PARENT": parent, "FLAGS": flags, "LINKS": 1,
              "XATTR": xattr}
    n = 3 if link is not None else 4 if xattr else 2
    out = b""
    for a in LAYOUTS[n]:
        name = ATTRS[a][0]
        out += when[a] if a < 4 else link if name == "SYMLINK" else \
            struct.pack("<Q", values[name])
    return struct.pack("<IHH", 0x2F505A, n | 1 << 10, len(link or b"")) + out


class Rows(Image):
    """A pool in RAID-Z, a sector at a time and with no tables, so that it
    is not written by what reads it."""

    def __init__(self, count, parity, ashift):
        Image.__init__(self, 0, 7, ashift)
        self.count, self.parity = count, parity
        self.sides = [(bytearray(SIZE), 20 + i) for i in range(count)]
        self.next = (1 << 20) - 4096        # some of it is past 1 MB

    @staticmethod
    def times(a, b):
        out = 0
        while b:
            out ^= a if b & 1 else 0
            a, b = a << 1 ^ (0x11D if a & 128 else 0), b >> 1
        return out

    def store(self, raw):
        s, n, p = 1 << self.ashift, self.count, self.parity
        rest = [raw[i:i + s].ljust(s, b"\0") for i in range(0, len(raw), s)]
        full, over = divmod(len(rest), n - p)
        columns = []
        for c in range(n - p if full else over):
            tall = full + (c < over)
            columns.append(rest[:tall])
            del rest[:tall]
        at, first = self.next, self.next // s
        for r in range(len(columns[0])):
            row = [c[r] if r < len(c) else bytes(s) for c in columns]
            sums = []
            for which in range(p):
                out = [0] * s
                for data in row:
                    # Each step multiplies what is there by 1, 2 or 4.
                    out = [self.times(a, 1 << which) ^ b
                           for a, b in zip(out, data)]
                sums.append(bytes(out))
            for c, data in enumerate(sums + row):
                if c >= p and r >= len(columns[c - p]):
                    continue
                if p == 1 and at & 1 << 20 and c < 2:
                    c = 1 - c
                where = first + r * n + c
                to = START + where // n * s
                self.sides[where % n][0][to:to + s] = data
        used = sum(len(c) for c in columns) + p * len(columns[0])
        self.next += -(-used // (p + 1)) * (p + 1) * s
        return at

    def tree(self):
        return {"type": "raidz", "id": 0, "guid": 7, "nparity": self.parity,
                "ashift": self.ashift,
                "asize": self.count * (SIZE - START - 2 * LABEL),
                "children": [{"type": "disk", "id": i, "guid": g,
                              "path": "/dev/sd%d1" % i}
                             for i, (_, g) in enumerate(self.sides)]}


class Spread(Rows):
    """A pool in dRAID. All of it is in the first 16 MB of each device, so
    only the first order of the devices is needed."""

    def __init__(self, count, parity, ashift, data, spares, failed=None):
        Rows.__init__(self, count, parity, ashift)
        self.width, self.spares = data + parity, spares
        self.order, self.failed = zfsdraid.orders(count)[0], failed
        self.next = -(-self.next // (self.width << ashift)) * (
            self.width << ashift)

    def store(self, raw):
        s, w, p = 1 << self.ashift, self.width, self.parity
        rest = [raw[i:i + s].ljust(s, b"\0") for i in range(0, len(raw), s)]
        full, over = divmod(len(rest), w - p)
        columns = []
        for c in range(w - p):
            tall = full + (c < over)
            columns.append((rest[:tall] + [bytes(s)])[:full + bool(over)])
            del rest[:tall]
        at = self.next
        for r in range(len(columns[0])):
            row = [c[r] for c in columns]
            for which in reversed(range(p)):
                out = [0] * s
                for data in row[-(w - p):]:
                    out = [self.times(a, 1 << which) ^ b
                           for a, b in zip(out, data)]
                row.insert(0, bytes(out))
            for c, data in enumerate(row):
                device = self.order[c]
                if device == self.failed:       # the first spare has it
                    device = self.order[-1]
                to = START + at // w + r * s
                self.sides[device][0][to:to + s] = data
        self.next += w * len(columns[0]) * s
        return at

    def tree(self):
        active = self.count - self.spares
        groups = next(n for n in range(1, 256) if n * self.width % active == 0)
        out = dict(Rows.tree(self), type="draid", asize=active * (
            SIZE - START - 2 * LABEL), draid_ndata=self.width - self.parity,
            draid_nspares=self.spares, draid_ngroups=groups)
        if self.failed is not None:
            out["children"][self.failed] = {
                "type": "spare", "id": self.failed, "guid": 70, "children": [
                    out["children"][self.failed],
                    {"type": "dspare", "id": 1, "guid": 71, "spareid": 0,
                     "path": "draid%d-0-0" % self.parity}]}
        return out


def files(img, old=False, drop=()):
    """A file system's objects, without those of the names in `drop`."""
    c, d = CONTENT, {}
    registry = {n: i | size << 24 for i, (n, size) in enumerate(ATTRS)}
    d[1] = img.dnode(21, micro(dict({"ROOT": 34, "VERSION": 4 if old else 5},
                                    **({} if old else {"SA_ATTRS": 2}))))
    d[2] = img.dnode(45, micro({"REGISTRY": 3, "LAYOUTS": 4}))
    d[3] = img.dnode(46, fat({"ZPL_" + n: v for n, v in registry.items()}),
                     4096)
    d[4] = img.dnode(47, fat({str(n): v for n, v in LAYOUTS.items()}), 4096)

    def add(num, kind, mode, size, data=b"", block=512, link=None, xattr=0,
            spill=None, parent=34, **how):
        if old:
            bonus = b"".join(struct.pack("<QQ", WHEN + i, 123456789)
                             for i in range(4)) + struct.pack(
                "<10Q", 5, kind << 12 | mode, size, parent, 1, xattr, 0, 0,
                1000, 100)
            # One access list in the record, and one in an object.
            bonus = (bonus.ljust(176, b"\0") + struct.pack(
                "<QIHH", 53 if num == 41 else 0, len(ACL), 1, 4) + (
                    ACL if num == 42 else b"") if num in (41, 42)
                     else bonus).ljust(264, b"\0")[:264]
            what = 17
            if link:
                if len(link) + 264 <= 320:
                    bonus += link
                else:
                    data = link
        else:
            bonus = attributes(kind, mode, size, xattr, link, 1000, parent,
                               num in (51, 52),
                               (9 if gone and num == 34 else 2)
                               if kind == 4 else 0,
                               # Given an earlier time on FreeBSD meanwhile.
                               -10 ** 6 if gone and num == 42 else 0)
            what = 44
        table = 20 if kind == 4 else 19
        d[num] = img.dnode(how.pop("type", table), data, block, bonus, what,
                           spill, **how)

    root = {"plain.txt": 8 << 60 | 40, "large.bin": 8 << 60 | 41,
            "tiny.txt": 8 << 60 | 42, "holes.bin": 8 << 60 | 43,
            "folder": 4 << 60 | 44, "link": 10 << 60 | 45,
            "pieces.bin": 8 << 60 | 47, "copies.bin": 8 << 60 | 48,
            "child": 4 << 60 | 49, "lost.txt": 8 << 60 | 60,
            "far.bin": 8 << 60 | 50}
    gone = {root.pop(n) & (1 << 48) - 1 for n in drop}
    add(34, 4, 0o755, 9, fat(root), 4096)
    add(40, 8, 0o644, len(c["plain"]), c["plain"], len(pad(c["plain"], 512)),
        how=(12, zlib.compress(pad(c["plain"], 512))), checksum=8,
        xattr=0 if old else 51)
    value = nvlist({"user.inline": b"small", "user.none": b""})
    add(41, 8, 0o600, len(c["large"]), c["large"], 16384,
        spill=None if old else img.pointer(pad(struct.pack(
            "<IHHH6xQ", 0x2F505A, 5 | 2 << 10, len(ACL), len(value), 4) +
            ACL + value, 512), 44))
    add(42, 8, 0o644, len(c["tiny"]),
        pointers=[img.kept(c["tiny"], 19, 512)])
    add(43, 8, 0o644, 30000, bytes(8192) + c["plain"][:4096] + bytes(4096),
        4096)
    add(44, 4, 0o700, 3, micro({"inside.txt": 8 << 60 | 46}))
    add(45, 10, 0o777, 60, link=b"to/" + b"x" * 57)
    add(46, 8, 0o640, 5, b"hello", parent=44)
    add(47, 8, 0o644, 8192, c["plain"][:8192], 8192, pieces=True)
    add(48, 8, 0o644, 4096, c["plain"][:4096], 4096, copies=2)
    add(49, 4, 0o755, 2, micro({}))
    add(50, 8, 0o644, 4096, c["plain"][:4096], 4096, device=5)
    if old:
        d[53] = img.dnode(17, ACL)
    else:
        add(51, 4, 0o755, 3, micro({"user.dir": 8 << 60 | 52}))
        add(52, 8, 0o644, 700, b"v" * 700, 1024)
    if 44 in gone:
        gone |= {46, 51, 52}
    for num in gone:
        d.pop(num, None)
    return img.objects(2, d)


LOG_MAGIC, LOG_SEED = struct.pack("<Q", 0x0210DA7AB10C7A11), (11, 22, 3)


def entry(kind, *what, txg=TXG + 1):
    """A record of the log, without its number: numbers and bytes."""
    body = b"".join(x if isinstance(x, bytes) else struct.pack("<Q", x)
                    for x in what)
    body += bytes(-len(body) % 8)
    return struct.pack("<QQQ", kind, 32 + len(body), txg), body


def made(number, name, folder=34, mode=8 << 12 | 0o666, kind=1, more=b""):
    return entry(kind, folder, number, mode, 1000, 1001, TXG + 1, WHEN + 5, 0,
                 0, name + b"\0" + more)


def put(number, at, data):
    return entry(9, number, at, len(data), 0, bytes(128), data)


def some_records(img):
    """Of each kind there is, over the dataset "child"."""
    far = img.pointer(b"far".ljust(4096, b"."), 19)
    return [
        made(50, b"new.txt"), put(50, 0, b"first words"),
        made(51, b"sub", mode=4 << 12 | 0o755, kind=2),
        made(52, b"below", 51), put(52, 8000, b"after a hole"),
        entry(9, 52, 4096, 4096, 0, far), entry(10, 52, 4100, 100),
        made(53, b"way", mode=10 << 12 | 0o777, kind=4, more=b"sub/below\0"),
        entry(7, 34, 50, b"second\0"), entry(8, 34, 51, b"new.txt\0moved\0"),
        entry(11, 50, 0x43, 0o600, 7, 0, 0, 0, 0, 0, 0),
        entry(11, 50, 8, 0, 0, 0, 5, 0, 0, 0, 0),
        entry(21, 50, 3, b"user.a\0one"), entry(21, 50, 3, b"user.b\0two"),
        entry(21, 50, 0, b"user.a\0"),
        entry(24, 50, 4096, 4096, 4096, 1, far),
        made(54, b"brief"), put(54, 0, b"was here"), entry(5, 34, b"brief\0"),
        made(55, b"brief"), entry(20, 55, 0, 10, 0, bytes(128)),
        entry(22, 34, 51, b"brief\0below\0"),
        entry(3, 40, 56, 4 << 12 | 0o700, 0, 0, 1, 0, 0, 0),
        made(57, b"user.old", 56), put(57, 0, b"way"),
        entry(8, 34, 34, b"in-child.txt\0renamed\0"),
        put(99, 0, b"nothing has this number"),
        entry(2, 34, 58, 4 << 12 | 0o755, 0, 0, 1, 0, 0, 0, b"gone\0"),
        entry(6, 34, b"gone\0"), entry(13, 40, 0),
        put(40, 1, b"H")]


def seal(block):
    """The checksum of a block of the log, which starts from what its
    pointer has. That has the number of the block, which is kept in the
    first bytes, that nothing uses."""
    used, = struct.unpack_from("<Q", block, 136)
    struct.pack_into("<4Q", block, 152, *LOG_SEED, block[0])
    struct.pack_into("<4Q", block, 152, *fletcher4(bytes(
        block[:-(-used // 4096) * 4096])))


def chain(img, device, blocks):
    """The pointer to the first of these blocks of records. Their place is
    kept first, as each one has the pointer to the next."""
    size, number, pointers = 8192, 0, []
    for i in range(len(blocks) + 1):
        pointers.append(struct.pack(
            "<16Q", device << 32 | 16, img.store(bytes(size)) // 512, 0, 0,
            0, 0, 15 | 15 << 16 | 2 << 32 | 9 << 40 | 9 << 48 | 1 << 63, 0, 0,
            0, TXG, 0, *LOG_SEED, i + 1))
    for i, rows in enumerate(blocks):
        body = bytearray(size)
        body[0], body[8:136], body[144:152] = i + 1, pointers[i + 1], \
            LOG_MAGIC
        at = 184
        for head, rest in rows:
            number += 1
            raw = head + struct.pack("<Q", number) + rest
            body[at:at + len(raw)] = raw
            at += len(raw)
        assert at <= size and len(body) == size
        struct.pack_into("<Q", body, 136, at)
        seal(body)
        where = struct.unpack_from("<Q", pointers[i], 8)[0] * 512
        img.data[START + where:START + where + size] = body
    return pointers[0]


def build(old=False, state=1, log=False, device=0, children=1,
          txgs=(TXG,), tree=None, checksum=7, ashift=9, whole=True,
          drop=(), forget=0, rows=None, lock=None):
    """With `drop`, those names were deleted after the state before this
    one, with a dataset and a snapshot. With `forget` 1 the pool has no way
    into that state any more, and with 2 the start of its file system has
    been written over as well."""
    # With `rows`, (devices, parity), this is a list of the devices of a pool
    # in RAID-Z, and with (devices, parity, data, spares) in dRAID.
    img = (Spread if len(rows) > 2 else Rows)(
        *rows[:2], ashift, *rows[2:]) if rows else Image(device, checksum, ashift)
    tree = img.tree() if rows else tree
    record = bytes(128)
    if log:
        record = chain(img, device, log if isinstance(log, list) else
                       [some_records(img)])
    # With `lock`, the dataset "secret" is encrypted and can be unlocked.
    if lock:
        img.lock = lock
        secret, secret_then = files(img, old, drop), files(img, old)
        img.lock = None
    before = files(img, old)
    main = files(img, old, drop) if drop else before
    child = img.objects(2, {
        1: img.dnode(21, micro({"ROOT": 34, "VERSION": 4})),
        34: img.dnode(20, micro({"in-child.txt": 8 << 60 | 40}), bonus=(
            bytes(64) + struct.pack("<10Q", 5, 4 << 12 | 0o755, 3, 34, 2, 0,
                                    0, 0, 0, 0)).ljust(264, b"\0"),
            bonus_kind=17),
        40: img.dnode(19, b"child", bonus=(
            bytes(64) + struct.pack("<10Q", 5, 8 << 12 | 0o644, 5, 34, 1, 0,
                                    0, 0, 0, 0)).ljust(264, b"\0"),
            bonus_kind=17)}, record)
    disk = img.objects(3, {1: img.dnode(23, CONTENT["plain"], 8192),
                           2: img.dnode(24, micro({"size": 16384}))})

    def folder(head, kids=0, props=0, more=b""):
        return img.dnode(12, more, bonus_kind=12, bonus=struct.pack(
            "<11Q", WHEN, head, 0, 0, kids, 0, 0, 0, 0, 0, props).ljust(
                256, b"\0"))

    def dataset(bp, snaps=0, txg=TXG, hidden=False, at=2):
        if hidden:
            w = list(struct.unpack("<16Q", bp))
            w[6] |= 1 << 61
            bp = struct.pack("<16Q", *w)
        return img.dnode(16, bonus_kind=16, bonus=(struct.pack(
            "<8Q", at, 0, 0, 0, snaps, 0, WHEN + txg, txg) + bytes(8) +
            struct.pack("<Q", 12345) + bytes(32) + struct.pack(
                "<Q", 0xABCD)).ljust(128, b"\0") + bp + bytes(64))

    mos = {
        1: img.dnode(1, fat({"root_dataset": 2, "features_for_read": 5,
                             "config": 20,
                             "com.delphix:log_spacemap_zap": 23}), 4096),
        2: folder(3, 4, 6), 3: dataset(main, 7),
        4: img.dnode(15, micro({"child": 8, "disk": 10, "secret": 12,
                                "$MOS": 14}, 1024), 1024),
        5: img.dnode(1, micro({"org.illumos:lz4_compress": 1,
                               "com.example:unused": 0})),
        6: img.dnode(1, fat({"mountpoint": b"/srv\0", "x": 1}), 4096),
        7: img.dnode(1, micro({"monday": 15})),
        8: folder(9), 9: dataset(child), 10: folder(11), 11: dataset(disk),
        12: folder(13), 13: dataset(child, hidden=True),
        15: dataset(child, txg=40),
    }
    # The pool's record of its space: one map, with some given back.
    config = nvlist({"vdev_tree": {"children": [{
        "id": device, "metaslab_shift": 23, "metaslab_array": 21,
        "asize": 1 << 23, "ashift": ashift, "com.delphix:vdev_zap_top": 25}]}})
    mos[20] = img.dnode(3, config, 4096, struct.pack("<Q", len(config)), 4)
    mos[21] = img.dnode(6, struct.pack("<Q", 22))
    words = [2 << 62, 100 << 16 | 99, 1 << 15 | 120 << 16 | 9,
             3 << 62 | 7 << 24 | device, 500, 3 << 62 | 7 << 24 | device,
             508]
    mos[22] = img.dnode(8, struct.pack("<7Q", *words), 4096,
                        struct.pack("<QQQ", 0, 56, 0), 7)
    # And what changed since, which is counted in 512 bytes: the first is
    # from before the map was written, and in it already.
    unit = 1 << ashift - 9
    mos[23] = img.dnode(1, micro({"2f": 24, "30": 26}))
    old_, new = (struct.pack("<4Q", *(
        x for kind, at, n in rows for x in (
            3 << 62 | n * unit - 1 << 24 | device, kind << 63 | at * unit)))
        for rows in (((0, 900, 8), (1, 100, 8)), ((1, 500, 4), (0, 700, 2))))
    mos[24], mos[26] = (img.dnode(8, x, 4096, struct.pack(
        "<QQQ", 0, 32, 0), 7) for x in (old_, new))
    mos[25] = img.dnode(1, micro({"com.delphix:ms_unflushed_phys_txgs": 27}))
    mos[27] = img.dnode(6, struct.pack("<Q", 0x30))
    if lock:
        mos[12] = folder(13, more=micro({"com.datto:crypto_key_obj": 31}))
        mos[13] = dataset(secret, at=12)
        mos[31] = img.dnode(1, fat(lock.record()), 4096)
    root, earlier = img.objects(1, mos), {}
    if drop:
        mos[3] = dataset(before, 7)
        mos[4] = img.dnode(15, micro({"child": 8, "disk": 10, "secret": 12,
                                      "was": 28}, 1024), 1024)
        mos[7] = img.dnode(1, micro({"monday": 15, "sunday": 30}))
        if lock:
            mos[13] = dataset(secret_then, at=12)
        mos[28], mos[29], mos[30] = folder(29), dataset(child), dataset(
            child, txg=30)
        if not forget:
            earlier[TXG - 1] = img.objects(1, mos)
    out = img.finish(root, state, tree, children, txgs, earlier)
    if rows:
        return out
    if forget > 1:
        at = (4 << 20) + struct.unpack_from("<Q", before, 8)[0] * 512
        out = out[:at] + bytes(512) + out[at + 512:]
    return out if whole else (out, img.next)
