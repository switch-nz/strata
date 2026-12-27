"""ZFS's own encryption: from a passphrase or key to the content of a block.

An encrypted dataset has a record in the pool with its two keys, which are
random, wrapped with the key the user has or with one made from the
passphrase. Only the content of files, their names and their attributes are
encrypted. How many files there are, their sizes and where their blocks are
can be seen without the key."""

import hashlib
import hmac
import struct

from ..crypto import ccm, ctr

# The kinds of object whose content is encrypted. The others are only signed.
ENCRYPTED = frozenset((9, 10, 17, 18, 19, 20, 22, 23, 25, 26, 27, 33, 34, 35,
                       36, 39, 40, 44, 45, 46, 47))
RECORD = "com.datto:crypto_key_obj"
SUITES = {3: ("AES-128-CCM", 16, False), 4: ("AES-192-CCM", 24, False),
          5: ("AES-256-CCM", 32, False), 6: ("AES-128-GCM", 16, True),
          7: ("AES-192-GCM", 24, True), 8: ("AES-256-GCM", 32, True)}
RAW, HEX, PASSPHRASE = 1, 2, 3
MAX_ROUNDS = 100000000


def is_encrypted(kind):
    return bool(kind & 0x20) if kind & 0x80 else kind in ENCRYPTED


class Record(object):
    """What the pool has on the keys of a dataset."""

    def __init__(self, table):
        try:
            self.suite = table["DSL_CRYPTO_SUITE"]
            self.name, self.length, self.gcm = SUITES[self.suite]
            self.guid = table["DSL_CRYPTO_GUID"]
            self.iv, self.mac = (
                bytes(table["DSL_CRYPTO_" + n]) for n in ("IV", "MAC"))
            self.wrapped = bytes(table["DSL_CRYPTO_MASTER_KEY_1"])[
                :self.length] + bytes(table["DSL_CRYPTO_HMAC_KEY_1"])
        except (KeyError, TypeError) as exc:
            raise ValueError("The record of a ZFS dataset's key is damaged "
                             "(%s)." % exc)
        self.root = table.get("DSL_CRYPTO_ROOT_DDOBJ")
        self.version = table.get("DSL_CRYPTO_VERSION") or 0
        self.form = table.get("keyformat")
        self.salt = table.get("pbkdf2salt") or 0
        self.rounds = table.get("pbkdf2iters") or 0
        if len(self.iv) != 12 or len(self.mac) != 16 or \
                len(self.wrapped) != self.length + 64 or not all(
                    isinstance(x, int) for x in (
                        self.guid, self.version, self.salt, self.rounds)) \
                or not all(x is None or isinstance(x, int)
                           for x in (self.root, self.form)):
            raise ValueError("The record of a ZFS dataset's key is damaged.")

    def unwrap(self, key):
        """The dataset's key, or None when this one does not open it."""
        extra = struct.pack("<3Q", self.guid, self.suite, self.version) \
            if self.version else struct.pack("<Q", self.guid)
        if self.gcm:
            if not hmac.compare_digest(ctr.gcm_tag(
                    key, self.iv, self.wrapped, extra), self.mac):
                return None
            plain = ctr.crypt(key, self.iv, 2, self.wrapped)
        else:
            try:
                plain = ccm.decrypt(key, self.iv, self.wrapped, self.mac,
                                    extra)
            except ccm.MacMismatch:
                return None
        return Key(self, plain[:self.length])


class Key(object):
    """Reads the blocks of a dataset, and of what is in it with its key."""

    def __init__(self, record, master):
        self.gcm, self.length = record.gcm, record.length
        self.master = master
        self.salts = {}

    def _for(self, salt):
        got = self.salts.get(salt)
        if got is None:
            # HKDF with SHA-512
            first = hmac.new(bytes(64), self.master, hashlib.sha512).digest()
            got = hmac.new(first, salt + b"\1", hashlib.sha512).digest()[
                :self.length]
            if len(self.salts) > 256:
                self.salts.clear()
            self.salts[salt] = got
        return got

    def _crypt(self, bp, data):
        # What is a block's third place in other datasets is this here.
        key = self._for(bp.raw[32:40])
        iv = bp.raw[40:48] + bp.raw[92:96]
        if self.gcm:
            return ctr.crypt(key, iv, 2, data)
        return ctr.crypt(key, b"\2" + iv, 1, data)

    def decrypt(self, bp, raw):
        if bp.kind != 10:
            return self._crypt(bp, raw)
        # Of a block of objects only the data beside each object is, where
        # it is of a kind that is encrypted.
        out, at, parts = bytearray(raw), 0, []
        while at + 512 <= len(raw):
            kind, count, bonus, flags = raw[at], raw[at + 3], raw[at + 4], \
                raw[at + 7]
            length, = struct.unpack_from("<H", raw, at + 10)
            end = at + (raw[at + 12] + 1) * 512
            start = at + 64 + count * 128
            stop = end - (128 if flags & 4 else 0)
            if kind and length and is_encrypted(bonus) and \
                    start < stop <= len(raw):
                parts.append((start, stop))
            at = end
        plain = self._crypt(bp, b"".join(raw[a:b] for a, b in parts))
        done = 0
        for a, b in parts:
            out[a:b] = plain[done:done + b - a]
            done += b - a
        return bytes(out)


    def decrypt_log(self, bp, raw, used):
        """A block of the log. What each record is, and pointers to blocks,
        are not encrypted."""
        out, at, parts = bytearray(raw), 184, []
        while at + 32 <= used:
            kind, size = struct.unpack_from("<QQ", raw, at)
            if size < 32 or size > used - at:
                break
            kind &= (1 << 63) - 1
            if kind == 9 and size >= 192:
                parts.append((at + 32, at + 64))
                if size > 192:
                    parts.append((at + 192, at + size))
            elif kind == 24:
                parts.append((at + 32, min(at + 64, at + size)))
            elif size > 32:
                parts.append((at + 32, at + size))
            at += size
        plain = self._crypt(bp, b"".join(raw[a:b] for a, b in parts))
        done = 0
        for a, b in parts:
            out[a:b] = plain[done:done + b - a]
            done += b - a
        return bytes(out)


class Keyring(object):
    """The secrets given for a pool, and the keys they opened. It is only
    ever kept in memory."""

    def __init__(self):
        self.secrets = []       # (form or None, bytes)
        self.keys = {}          # number of a dataset's key -> Key
        self._derived, self._tried = {}, {}

    @staticmethod
    def forms(secret):
        """[(form, bytes)] of what a text or the content of a key file can
        be."""
        out = []
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        elif len(secret) == 32:
            out.append((RAW, secret))
        line = secret.split(b"\n")[0].rstrip(b"\r")
        try:
            text = line.decode("ascii").strip()
            if len(text) == 64:
                # A key can also be typed in as its digits.
                out += [(form, bytes.fromhex(text)) for form in (HEX, RAW)]
        except ValueError:
            pass
        if 8 <= len(line) <= 512:
            out.append((PASSPHRASE, line))
        return out

    def add(self, secret):
        new = [f for f in self.forms(secret) if f not in self.secrets]
        self.secrets += new
        self._tried.clear()
        return new

    def drop(self, forms):
        self.secrets = [f for f in self.secrets if f not in forms]

    def key(self, record):
        """The key of a dataset, or None while it is not known."""
        got = self.keys.get(record.guid)
        if got is None and self.secrets:
            tried = record.mac + record.iv
            if self._tried.get(tried):
                return None
            for form, secret in self.secrets:
                if form != record.form:
                    continue
                if form == PASSPHRASE:
                    if not 0 < record.rounds <= MAX_ROUNDS:
                        continue
                    how = secret, record.salt, record.rounds
                    if how not in self._derived:
                        self._derived[how] = hashlib.pbkdf2_hmac(
                            "sha1", secret, struct.pack("<Q", record.salt),
                            record.rounds, 32)
                    secret = self._derived[how]
                got = record.unwrap(secret)
                if got is not None:
                    self.keys[record.guid] = got
                    return got
            self._tried[tried] = True
        return got
