"""Apple's encrypted disk images ("encrcdsa", version 2): any image hdiutil
makes with -encryption. The header holds the disk's keys, wrapped with a
passphrase; behind it, the whole of another image (a DMG, a sparse image, or a
plain disk) is encrypted in chunks. In a sparse bundle the header is the file
"token", and each band is encrypted.

Nothing decrypted is written anywhere: `Decrypted` stands in for the file that
the reader of the inner image would otherwise be given."""

import hashlib
import hmac
import io
import struct
import threading
from collections import OrderedDict

from .crypto import aes as aes_mod
from .crypto import des

MAGIC = b"encrcdsa"
OLD_MAGIC = b"cdsaencr"         # version 1, at the end of the file
HEADER = 76
MAX_KEYS = 64
MAX_KEY_RECORD = 1 << 16
MAX_ITERATIONS = 10000000

ALG_AES = 0x80000001
MODE_CBC = 5
KEY_PASSPHRASE = 1
KEY_KINDS = {1: "passphrase", 2: "certificate", 3: "keybag"}
KDF_PBKDF2 = 103
WRAP_3DES = 17
WRAP_AES = 0x80000001           # what macOS 26 writes
KEY_SUFFIX = b"CKIE\0"
HMAC_KEY = 20


class EncryptionError(Exception):

    def __init__(self, message, advice=""):
        super().__init__(message)
        self.message = message
        self.advice = advice


class WrongPassword(EncryptionError):
    pass


def looks_encrypted(head):
    return head[:8] == MAGIC


def size_of(fh):
    """The length of an open file, or of what stands in for one."""
    fh.seek(0, io.SEEK_END)
    return fh.tell()


class Header:
    """What the start of an encrypted image says. `read(offset, length)`
    reads from the file."""

    def __init__(self, read):
        head = read(0, HEADER)
        if len(head) < HEADER or not looks_encrypted(head):
            raise EncryptionError("The encryption header is cut short")
        (self.version, self.iv_size, mode, algorithm, self.key_bits,
         _prng, _prng_bits) = struct.unpack_from(">7I", head, 8)
        self.uuid = head[36:52]
        self.block, self.data_size, self.data_offset, count = \
            struct.unpack_from(">IQQI", head, 52)
        if self.version != 2:
            raise EncryptionError(
                "Version %d of the encryption is not read" % self.version)
        if algorithm != ALG_AES or mode != MODE_CBC \
                or self.key_bits not in (128, 192, 256) \
                or self.iv_size != 16:
            raise EncryptionError(
                "The disk is encrypted in a way Strata does not read "
                "(algorithm %#x, mode %d, %d bits)" % (
                    algorithm, mode, self.key_bits))
        if not 16 <= self.block <= 1 << 24 or self.block % 16 \
                or max(self.data_offset, self.data_size) >= 1 << 62:
            raise EncryptionError("The encryption header is damaged")
        if not 0 < count <= MAX_KEYS:
            raise EncryptionError("The encryption header holds no key")
        table = read(HEADER, 20 * count)
        if len(table) < 20 * count:
            raise EncryptionError("The encryption header is cut short")
        self.kinds, self._records = [], []
        for i in range(count):
            kind, at, size = struct.unpack_from(">IQQ", table, 20 * i)
            self.kinds.append(KEY_KINDS.get(kind, "type %d" % kind))
            if kind == KEY_PASSPHRASE and size <= MAX_KEY_RECORD:
                self._records.append(read(at, size))

    def unlock(self, password):
        """The disk's (AES key, HMAC key), or an EncryptionError."""
        if not self._records:
            raise EncryptionError(
                "The image cannot be opened with a password, only with: "
                + ", ".join(sorted(set(self.kinds))))
        if isinstance(password, str):
            password = password.encode("utf-8")
        refused = None
        for record in self._records:
            try:
                got = self._unwrap(record, password)
            except EncryptionError as exc:
                refused = exc
                continue
            if got:
                return got
        if refused is not None:
            raise refused
        raise WrongPassword("The password is not the one of this image")

    def _unwrap(self, record, password):
        if len(record) < 104:
            raise EncryptionError("The record of the key is cut short")
        kdf, _prng, rounds, salt_len = struct.unpack_from(">4I", record, 0)
        iv_len, = struct.unpack_from(">I", record, 48)
        bits, algorithm, _padding, _mode, size = struct.unpack_from(
            ">5I", record, 84)
        # macOS 26 gives AES an IV of 8 bytes too, and zeros after it.
        if kdf != KDF_PBKDF2 or bits != 192 or iv_len != 8 \
                or algorithm not in (WRAP_3DES, WRAP_AES):
            raise EncryptionError(
                "The key is wrapped in a way Strata does not read (%d, %d, "
                "%d bits)" % (kdf, algorithm, bits))
        blob = record[104:104 + size]
        unit = 16 if algorithm == WRAP_AES else 8
        if not 0 < rounds <= MAX_ITERATIONS or not 0 < salt_len <= 32 \
                or not size or size % unit or len(blob) != size:
            raise EncryptionError("The record of the key is damaged")
        kek = hashlib.pbkdf2_hmac("sha1", password, record[16:16 + salt_len],
                                  rounds, 24)
        if algorithm == WRAP_AES:
            plain = aes_mod.cbc_decrypt(aes_mod.AES(kek),
                                        record[52:60] + bytes(8), blob)
        else:
            plain = des.cbc_decrypt(kek, record[52:60], blob)
        pad = plain[-1]
        if not 1 <= pad <= unit or plain[-pad:] != bytes([pad]) * pad:
            return None
        plain = plain[:-pad]
        cut = self.key_bits // 8
        if plain[cut + HMAC_KEY:] not in (b"", KEY_SUFFIX) \
                or len(plain) < cut + HMAC_KEY:
            return None
        return plain[:cut], plain[cut:cut + HMAC_KEY]

    def describe(self):
        return "AES-%d" % self.key_bits


class Decrypted:
    """The decrypted content of an open file, to be read as a file is.
    `fh` is taken over: close() closes it."""

    GROUP = 1 << 16             # decrypted and kept at a time
    KEEP = 64

    def __init__(self, fh, keys, block, offset=0, size=None):
        self._fh, self._block, self._offset = fh, block, offset
        self._key, self._mac = aes_mod.AES(keys[0]), keys[1]
        held = max(0, size_of(fh) - offset)
        self.size = held if size is None else size
        self.missing = max(0, self.size - held)
        self._held = held
        self._group = max(self.GROUP // block, 1) * block
        self._groups = OrderedDict()
        self._lock = threading.Lock()
        self._pos = 0

    def _decrypt(self, index):
        """The group of chunks with this number."""
        got = self._groups.get(index)
        if got is not None:
            self._groups.move_to_end(index)
            return got
        at = index * self._group
        if at >= self._held:
            return b""
        self._fh.seek(self._offset + at)
        data = self._fh.read(self._group)
        # The last chunk is whole in the file, also where the disk ends in it.
        data = data[:len(data) // 16 * 16]
        out = bytearray()
        for i in range(0, len(data), self._block):
            number = struct.pack(">I", (at + i) // self._block & 0xFFFFFFFF)
            iv = hmac.new(self._mac, number, hashlib.sha1).digest()[:16]
            out += aes_mod.cbc_decrypt(self._key, iv,
                                       data[i:i + self._block])
        got = self._groups[index] = bytes(out)
        while len(self._groups) > self.KEEP:
            self._groups.popitem(last=False)
        return got

    def read(self, n=-1):
        left = max(0, self.size - self._pos)
        n = left if n is None or n < 0 else min(n, left)
        out = bytearray()
        with self._lock:
            while n > 0:
                index, skip = divmod(self._pos, self._group)
                part = self._decrypt(index)[skip:skip + n]
                if not part:
                    break
                out += part
                self._pos += len(part)
                n -= len(part)
        return bytes(out)

    def seek(self, off, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos}.get(whence, self.size)
        self._pos = max(0, base + off)
        return self._pos

    def tell(self):
        return self._pos

    def close(self):
        self._fh.close()
        self._groups.clear()


def open_header(fh):
    end = size_of(fh)

    def read(offset, length):
        if offset >= end:
            return b""
        fh.seek(offset)
        return fh.read(length)
    return Header(read)
