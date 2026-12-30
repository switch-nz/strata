"""Key bags of an encrypted APFS volume (FileVault on macOS 10.13 and
later, and encrypted external APFS disks).

Layout from Apple's "Apple File System Reference" (kb_locker_t,
keybag_entry_t, the KB_TAG_* values) and from the libfsapfs format notes
for the DER-like blobs inside the entries, which Apple does not document.
Checked against libfsapfs itself (tests/crosscheck_more.py).

* The container key bag (nx_keylocker) is AES-XTS with the container UUID
  as both keys; each 512-byte sector's tweak is its sector number from the
  start of the container. It holds, per volume, the wrapped volume
  encryption key (VEK, KB_TAG_VOLUME_KEY) and where the volume's own key
  bag is (KB_TAG_VOLUME_UNLOCK_RECORDS).
* The volume key bag is the same, with the volume UUID as both keys. It
  holds one key encrypting key (KEK) per user, the recovery key and any
  institutional key, each wrapped under PBKDF2-SHA256 of that passphrase.
* A KEK unwraps (RFC 3394) the VEK. A VEK flagged as Core Storage
  compatible is 128 bits, its tweak key SHA-256(VEK + the blob's UUID)
  truncated; otherwise the VEK is 256 bits, the two XTS halves.
"""

import hashlib
import struct
import uuid

from ..crypto import aes
from ..filevault import aes_unwrap, WRAP_IV

KEYBAG_CONTAINER = b"syek"     # 'keys' little-endian
KEYBAG_VOLUME = b"scer"        # 'recs'

KB_TAG_VOLUME_KEY = 2
KB_TAG_VOLUME_UNLOCK_RECORDS = 3
KB_TAG_VOLUME_PASSPHRASE_HINT = 4

# Well-known key bag entry UUIDs (Apple File System Reference).
RECOVERY_UUID = uuid.UUID("ebc6c064-0000-11aa-aa11-00306543ecac")
INSTITUTIONAL_RECOVERY_UUID = uuid.UUID(
    "c064ebc6-0000-11aa-aa11-00306543ecac")
INSTITUTIONAL_USER_UUID = uuid.UUID("2fa31400-baff-4de7-ae2a-c3aa6e1fd340")

SECTOR = 512


class KeybagError(ValueError):
    pass


def decrypt_sectors(key1, key2, first_sector, data):
    """AES-XTS over 512-byte units, tweaked by sector number."""
    k1 = key1 if isinstance(key1, aes.AES) else aes.AES(bytes(key1))
    k2 = key2 if isinstance(key2, aes.AES) else aes.AES(bytes(key2))
    out = bytearray()
    for i in range(0, len(data) - len(data) % 16, SECTOR):
        out += aes.xts_decrypt(k1, k2, first_sector + i // SECTOR,
                               data[i:i + SECTOR])
    return bytes(out)


def _der(blob, at=0, end=None):
    """Yield (tag, value) from a run of DER-like tag/length/value items."""
    end = len(blob) if end is None else end
    while at + 2 <= end:
        tag = blob[at]
        ln = blob[at + 1]
        at += 2
        if tag == 0 and ln == 0:
            return
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0 or n > 4 or at + n > end:
                raise KeybagError("bad length in key blob")
            ln = int.from_bytes(blob[at:at + n], "big")
            at += n
        if at + ln > end:
            raise KeybagError("key blob item runs past its end")
        yield tag, blob[at:at + ln]
        at += ln


class WrappedKey:
    """A KEK or VEK blob: 0x30 { 0x81 hmac, 0x82 salt, 0xa3 { 0x81 uuid,
    0x82 metadata (flags), 0x83 wrapped key, 0x84 iterations, 0x85 salt } }.
    """

    def __init__(self, blob):
        outer = dict(_der(blob))
        seq = outer.get(0x30)
        if seq is None:
            raise KeybagError("key blob is not a sequence")
        top = dict(_der(seq))
        inner = top.get(0xA3)
        if inner is None:
            raise KeybagError("key blob has no wrapped key")
        f = dict(_der(inner))
        self.uuid = f.get(0x81, b"")
        meta = f.get(0x82, b"")
        # 8 bytes: flags first. 22 bytes (container key bags written by
        # macOS 26): the first word is something else and the key is
        # AES-256 (libfsapfs's notes).
        self.flags = struct.unpack_from("<I", meta, 0)[0] \
            if len(meta) == 8 else 0
        # The 16 bytes that a user's record then has at its end name the
        # security chip (T2, Apple silicon) whose own key also went into this
        # one. macOS 26 writes 8 bytes for a volume that a password opens.
        self.chip = meta[6:22] if len(meta) == 22 and any(meta[6:]) else b""
        # Always a 40-byte field; a 128-bit key uses its first 24 bytes.
        self.wrapped = f.get(0x83, b"")
        it = f.get(0x84, b"")
        # An iteration count is at most 8 bytes; macOS 26 container key bag
        # entries carry a 16-byte value here that is not one.
        self.iterations = int.from_bytes(it, "big") if 0 < len(it) <= 8 \
            else 0
        salt = f.get(0x85, b"")
        self.salt = salt if len(salt) == 16 else b""

    @property
    def key_size(self):
        # Flag 0x2: Core Storage compatible, 128-bit. 0 and 0x10: 256-bit.
        return 16 if self.flags & 0x2 else 32

    def unwrap_with_password(self, password):
        if not (self.salt and self.iterations and self.wrapped):
            return None
        pk = hashlib.pbkdf2_hmac("sha256", password, self.salt,
                                 self.iterations, self.key_size)
        return self.unwrap(pk)

    def unwrap(self, key):
        n = self.key_size
        if len(self.wrapped) < n + 8 or len(key) < n:
            return None
        iv, plain = aes_unwrap(bytes(key[:n]), self.wrapped[:n + 8])
        return plain if iv == WRAP_IV else None


class Entry:
    def __init__(self, ident, tag, data):
        self.uuid = uuid.UUID(bytes=bytes(ident))
        self.tag = tag
        self.data = data


def parse_keybag(buf, kind):
    """Entries of a decrypted key bag block (object header, kb_locker_t,
    then 16-byte-aligned keybag_entry_t records)."""
    if len(buf) < 48:
        raise KeybagError("key bag block is short")
    if buf[24:28] != kind:
        raise KeybagError("not a key bag of the expected kind (wrong key?)")
    version, nkeys, nbytes = struct.unpack_from("<HHI", buf, 32)
    if version != 2:
        raise KeybagError("key bag version %d" % version)
    end = min(len(buf), 32 + nbytes)
    at = 48
    out = []
    for _ in range(nkeys):
        if at + 24 > end:
            break
        ident = buf[at:at + 16]
        tag, keylen = struct.unpack_from("<HH", buf, at + 16)
        data = buf[at + 24:at + 24 + keylen]
        out.append(Entry(ident, tag, data))
        at += (24 + keylen + 15) & ~15
    return out


def read_keybag(source, block_size, paddr, count, key, kind):
    """Read and decrypt a key bag at a container block, with `key` (a UUID's
    16 bytes) as both XTS keys and sector numbers from the container start
    as tweaks."""
    if not paddr or not count:
        return None
    count = min(count, 16)
    raw = source.read_at(paddr * block_size, count * block_size)
    if len(raw) < block_size:
        return None
    plain = decrypt_sectors(key, key, paddr * block_size // SECTOR, raw)
    try:
        return parse_keybag(plain, kind)
    except KeybagError:
        # Some containers keep the container key bag unencrypted.
        if raw[24:28] == kind:
            return parse_keybag(raw, kind)
        raise


def unlock_volume(source, block_size, container_uuid, keylocker,
                  volume_uuid, password, progress=None):
    """Return (k1, k2, how, users) for the volume, or (None, None, reason,
    users). `users` lists who could unlock it (for the examiner)."""
    cbag = read_keybag(source, block_size, keylocker[0], keylocker[1],
                       container_uuid, KEYBAG_CONTAINER)
    if not cbag:
        return None, None, "no container key bag", []
    vuuid = uuid.UUID(bytes=bytes(volume_uuid))
    veks = [WrappedKey(e.data) for e in cbag
            if e.uuid == vuuid and e.tag == KB_TAG_VOLUME_KEY]
    recs = [e for e in cbag
            if e.uuid == vuuid and e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS]
    if not veks:
        return None, None, "no volume key for this volume", []
    if not recs or len(recs[0].data) < 16:
        return None, None, "no volume key bag for this volume", []
    paddr, count = struct.unpack_from("<QQ", recs[0].data, 0)
    vbag = read_keybag(source, block_size, paddr, count, volume_uuid,
                       KEYBAG_VOLUME)
    users = []
    keks = []
    hint = None
    for e in vbag or []:
        if e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS:
            try:
                keks.append((e.uuid, WrappedKey(e.data)))
            except KeybagError:
                continue
            users.append({"user": str(e.uuid), "kind": _kind(e.uuid)})
            if keks[-1][1].chip:
                users[-1]["chip"] = True
        elif e.tag == KB_TAG_VOLUME_PASSPHRASE_HINT:
            hint = e.data.decode("utf-8", "replace")
    if hint:
        for u in users:
            u["hint"] = hint
    if password is None:
        return None, None, None, users
    if not isinstance(password, bytes):
        password = password.encode("utf-8")
    for n, (who, kek_blob) in enumerate(keks):
        if progress:
            progress(n / max(1, len(keks)))
        kek = kek_blob.unwrap_with_password(password)
        if kek is None:
            continue
        for vek_blob in veks:
            vek = vek_blob.unwrap(kek)
            if vek is None:
                continue
            if len(vek) == 16:
                k2 = hashlib.sha256(vek + bytes(vek_blob.uuid)).digest()[:16]
                return vek, k2, _kind(who), users
            return vek[:16], vek[16:32], _kind(who), users
    return None, None, "incorrect password", users


def _kind(u):
    if u == RECOVERY_UUID:
        return "recovery"
    if u in (INSTITUTIONAL_RECOVERY_UUID, INSTITUTIONAL_USER_UUID):
        return "institutional"
    return "password"
