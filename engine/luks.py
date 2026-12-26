import hashlib
import json
import struct

from .crypto import aes
from .crypto import argon2

from .text import t as _t

MAGIC = b"LUKS\xba\xbe"
SLOT_ENABLED = 0x00AC71F3
SECTOR = 512
LUKS1_HEADER = 592

class Unsupported(Exception):
    pass

def looks_like_luks(head):
    return len(head) >= 6 and head[:6] == MAGIC

# Where the second header of LUKS2 can be: right after the first, whose size
# is one of these.
SECOND = tuple(1 << n for n in range(14, 23))
SECOND_MAGIC = b"SKUL\xba\xbe"


def header2(source, at):
    """The LUKS2 header at `at` as (whether its checksum is right, its
    sequence number, its bytes); None where there is none."""
    head = source.read_at(at, 4096)
    if len(head) < 4096 or head[:6] != (SECOND_MAGIC if at else MAGIC) \
            or head[6:8] != b"\0\2":
        return None
    size, number = struct.unpack_from(">QQ", head, 8)
    place, = struct.unpack_from(">Q", head, 256)
    if size not in SECOND or place != at:
        return False, number, head
    raw = source.read_at(at, size)
    try:
        want = hashlib.new(_cstr(head[72:104]), raw[:448] + bytes(64)
                           + raw[512:]).digest()
    except ValueError:
        return False, number, raw
    return raw[448:448 + len(want)] == want, number, raw


def second_header(source):
    """(offset, bytes) of the second header of a LUKS2 volume, if its
    checksum is right."""
    for at in SECOND:
        got = header2(source, at)
        if got and got[0]:
            return at, got[2]
    return None


def _cstr(b):
    return b.split(b"\x00")[0].decode("ascii", "replace")

def _diffuse(src, size, hashname):
    dsize = hashlib.new(hashname).digest_size
    out = bytearray()
    blocks, padding = divmod(size, dsize)
    for i in range(blocks):
        out += hashlib.new(
            hashname,
            struct.pack(">I", i) + src[i * dsize:(i + 1) * dsize]).digest()
    if padding:
        out += hashlib.new(
            hashname,
            struct.pack(">I", blocks) + src[blocks * dsize:size]).digest()[:padding]
    return bytes(out)

def af_merge(data, blocksize, stripes, hashname):
    d = bytes(blocksize)
    for i in range(stripes - 1):
        chunk = data[i * blocksize:(i + 1) * blocksize]
        d = bytes(x ^ y for x, y in zip(d, chunk))
        d = _diffuse(d, blocksize, hashname)
    last = data[(stripes - 1) * blocksize:stripes * blocksize]
    return bytes(x ^ y for x, y in zip(d, last))

def _decrypt_region(cipher_name, mode, key, data, start_sector=0,
                    sector_size=SECTOR):
    # `start_sector`, and the number each sector's IV is made from, count
    # 512 bytes whatever `sector_size` is: with 4096-byte sectors they go
    # 0, 8, 16 (dm-crypt without iv_large_sectors, which LUKS never sets).
    step = sector_size // SECTOR
    if cipher_name != "aes":
        raise Unsupported(_t("luks.cipher_r_supported_only")
                          % cipher_name)
    out = bytearray()
    if mode.startswith("xts-"):
        half = len(key) // 2
        k1, k2 = aes.AES(key[:half]), aes.AES(key[half:])
        for i in range(0, len(data), sector_size):
            out += aes.xts_decrypt(k1, k2, start_sector + i // sector_size * step,
                                   data[i:i + sector_size],
                                   sector_size=sector_size)
        return bytes(out)
    if mode == "ecb":
        # ECB, block by block: a CBC decryption with a zero IV, each block
        # then XORed with the ciphertext block before it, gives D(C_i) for
        # every block, so the fast CBC path does the work.
        c = aes.AES(key)
        whole = len(data) - len(data) % 16
        cbc = aes.cbc_decrypt(c, bytes(16), bytes(data[:whole]))
        prev = bytes(16) + bytes(data[:whole - 16]) if whole else b""
        return bytes(x ^ y for x, y in zip(cbc, prev)) if whole else b""
    if mode.startswith("cbc-"):
        c = aes.AES(key)
        ivmode = mode.split("-", 1)[1]
        for i in range(0, len(data), sector_size):
            sec = start_sector + i // sector_size * step
            if ivmode == "plain" or ivmode == "plain64":
                iv = struct.pack("<Q", sec) + b"\x00" * 8 if ivmode == "plain64" \
                    else struct.pack("<I", sec & 0xFFFFFFFF) + b"\x00" * 12
            elif ivmode.startswith("essiv"):
                h = ivmode.split(":", 1)[1] if ":" in ivmode else "sha256"
                salt = hashlib.new(h, key).digest()
                iv = aes.AES(salt).encrypt_block(
                    struct.pack("<Q", sec) + b"\x00" * 8)
            else:
                raise Unsupported(_t("luks.cbc_iv_mode_r") % ivmode)
            out += aes.cbc_decrypt(c, iv, data[i:i + sector_size])
        return bytes(out)
    raise Unsupported(_t("luks.cipher_mode_r_supported") % mode)

class KeySlot:
    def __init__(self, index, active, iterations, salt, offset, stripes):
        self.index = index
        self.active = active == SLOT_ENABLED
        self.iterations = iterations
        self.salt = salt
        self.offset = offset
        self.stripes = stripes
        self.kdf_type = None
        self.kdf_params = {}
        self.area = {}
        self.af = {}
        self.digest = None

    def info(self):
        d = {"slot": self.index, "active": self.active,
             "iterations": self.iterations, "stripes": self.stripes,
             "key_material_offset": self.offset * SECTOR}
        if self.kdf_type:
            d["kdf"] = {"type": self.kdf_type}
            d["kdf"].update({k: v for k, v in self.kdf_params.items()
                             if k != "salt"})
        return d

def readable(vault):
    """Whether the volume's cipher is one that is read here, so that a
    password that opens nothing is a wrong one."""
    try:
        _decrypt_region(vault.cipher_name, vault.cipher_mode,
                        bytes(vault.key_bytes), bytes(SECTOR))
        hashlib.new(vault.hash_spec)
    except (Unsupported, ValueError):
        return False
    return True


class Luks:

    def __init__(self, source, size=None):
        self.source = source
        self.size = size if size is not None else getattr(source, "size", 0)
        self.sector_size = SECTOR
        self.findings = []
        self.slots = []
        self.master_key = None
        self.version = None
        self.valid = False
        self._slot_cache = {}
        self.refusal = None         # why a right key would still not help
        self._parse()

    def _parse(self):
        head = self.source.read_at(0, 4096)
        if not looks_like_luks(head):
            return
        self.version = struct.unpack_from(">H", head, 6)[0]
        if self.version == 1:
            if len(head) < LUKS1_HEADER:
                self.findings.append(_t("luks.header_truncated"))
                return
            self._parse_v1(head)
        elif self.version == 2:
            try:
                self._parse_v2()
            except (AttributeError, TypeError, ValueError, KeyError,
                    OverflowError) as exc:
                # The JSON parsed but does not have the shape LUKS2
                # gives it: a number where an object belongs, a slot id
                # that is not a number, and so on.
                self.slots = []
                self.valid = False
                self.findings.append(_t("luks.metadata_malformed") % exc)
        else:
            self.findings.append("Unknown LUKS version %d." % self.version)

    def _parse_v1(self, head):
        self.cipher_name = _cstr(head[8:40])
        self.cipher_mode = _cstr(head[40:72])
        self.hash_spec = _cstr(head[72:104])
        (self.payload_sector, self.key_bytes) = struct.unpack_from(">II", head, 104)
        self.mk_digest = head[112:132]
        self.mk_salt = head[132:164]
        self.mk_iter = struct.unpack_from(">I", head, 164)[0]
        self.uuid = _cstr(head[168:208])
        self.payload_offset = self.payload_sector * SECTOR
        for i in range(8):
            base = 208 + i * 48
            active, iters = struct.unpack_from(">II", head, base)
            salt = head[base + 8:base + 40]
            off, stripes = struct.unpack_from(">II", head, base + 40)
            self.slots.append(KeySlot(i, active, iters, salt, off, stripes))
        try:
            hashlib.new(self.hash_spec)
        except ValueError:
            self.findings.append(
                "Header names hash %r, which this Python's hashlib does not "
                "provide." % self.hash_spec)
        self.valid = True

    def _parse_v2(self):
        first = header2(self.source, 0)
        second = second_header(self.source)
        blob = meta = None
        if first and first[0]:
            blob = first[2]
            if second and struct.unpack_from(">Q", second[1], 16)[0] \
                    > first[1]:
                # What was written last counts, as for cryptsetup.
                blob = second[1]
                self.findings.append(_t("luks.newer_header_used"))
        elif second:
            blob = second[1]
            self.findings.append(_t("luks.backup_header_used"))
        if blob:
            meta = self._json_area(blob, 4096, len(blob))
        if meta is None:
            # Neither has a right checksum: what can still be read of them.
            blob = self.source.read_at(0, 4 << 20)
            size, = struct.unpack_from(">Q", blob, 8)
            if size not in SECOND:
                size = 64 << 10
            meta = self._json_area(blob, 4096, size)
            if meta is None:
                back = self.source.read_at(size, size)
                meta = self._json_area(back, 4096, size)
            if meta is not None:
                self.findings.append(_t("luks.header_unsound"))
        self.uuid = _cstr(blob[168:208])
        if meta is None:
            self.findings.append(
                "The LUKS2 JSON metadata area did not parse.")
            return
        self.meta = meta
        segs = meta.get("segments") or {}
        seg = next(iter(segs.values()), {})
        self.payload_offset = int(seg.get("offset") or 0)
        seg_size = seg.get("size")
        if seg_size and seg_size != "dynamic":
            try:
                self.segment_size = int(seg_size)
            except ValueError:
                pass
        if len(segs) > 1:
            self.refusal = _t("luks.reencryption")
        elif seg.get("integrity"):
            self.refusal = _t("luks.integrity")
        enc = seg.get("encryption") or "aes-xts-plain64"
        bits = enc.split("-")
        self.cipher_name = bits[0]
        self.cipher_mode = "-".join(bits[1:]) or "xts-plain64"
        self.sector_size = int(seg.get("sector_size") or SECTOR)
        if self.sector_size not in (512, 1024, 2048, 4096):
            raise ValueError("sector size %d" % self.sector_size)
        # added to every (512-byte) sector number before it becomes the IV
        self.iv_tweak = int(seg.get("iv_tweak") or 0)

        digests = meta.get("digests") or {}
        digest_by_slot = {}
        for dig in digests.values():
            for sid in dig.get("keyslots") or []:
                digest_by_slot[sid] = {
                    "hash": dig.get("hash") or "sha256",
                    "salt": _b64(dig.get("salt") or ""),
                    "iterations": int(dig.get("iterations") or 0),
                    "digest": _b64(dig.get("digest") or ""),
                }
        slow = []
        for sid, slot in sorted((meta.get("keyslots") or {}).items()):
            kdf = slot.get("kdf") or {}
            area = slot.get("area") or {}
            af = slot.get("af") or {}
            kdf_type = kdf.get("type") or "?"
            ks = KeySlot(int(sid), SLOT_ENABLED,
                         int(kdf.get("iterations") or 0),
                         _b64(kdf.get("salt") or ""),
                         int(area.get("offset") or 0) // SECTOR,
                         int(af.get("stripes") or 4000))
            ks.key_bytes = int(slot.get("key_size") or 32)
            ks.kdf_type = kdf_type
            ks.kdf_params = dict(kdf)
            ks.area = {"offset": int(area.get("offset") or 0),
                       "size": int(area.get("size") or 0),
                       "encryption": area.get("encryption")
                                     or "aes-xts-plain64",
                       "key_size": int(area.get("key_size") or 0)}
            ks.af = {"stripes": int(af.get("stripes") or 4000),
                     "hash": af.get("hash") or "sha256"}
            ks.digest = digest_by_slot.get(sid)
            self.slots.append(ks)
            if kdf_type.startswith("argon2"):
                slow.append((ks.index,
                             int(kdf.get("memory") or 0),
                             int(kdf.get("time") or 0)))
        self.key_bytes = max([getattr(s, "key_bytes", 32)
                              for s in self.slots] or [32])
        self.hash_spec = "sha256"
        self.valid = True
        if self.cipher_name != "aes" and not self.refusal:
            self.refusal = _t("luks.cipher_r_supported_only") \
                % self.cipher_name
        if self.refusal:
            self.findings.append(self.refusal)
        if slow and not any(s.kdf_type == "pbkdf2" for s in self.slots):
            for index, memory, tm in slow:
                self.findings.append(_t("luks.argon2_slow_note")
                                     % (index, memory // 1024, tm))

    def _json_area(self, blob, start, stop):
        text = blob[start:stop]
        end = text.find(b"\x00")
        try:
            return json.loads(
                text[:end if end > 0 else len(text)].decode("utf-8"))
        except Exception:
            return None

    def export_key(self):
        return self.master_key

    def restore_key(self, key):
        """Unlock from a key kept by an earlier unlock. A v1 key is checked
        against the header's digest; v2 keys are checked against the digest
        in the header's digest area."""
        if not self.valid or not key or self.refusal:
            return False
        key = bytes(key)
        try:
            if self.version == 1:
                ok = hashlib.pbkdf2_hmac(
                    self.hash_spec, key, self.mk_salt, self.mk_iter,
                    len(self.mk_digest)) == self.mk_digest
            else:
                ok = self._check_v2_key(key)
        except Exception:
            ok = False
        if ok:
            self.master_key = key
        return ok

    def _check_v2_key(self, key):
        for slot in self.slots:
            dig = slot.digest
            if dig and hashlib.pbkdf2_hmac(
                    dig["hash"], key, dig["salt"], dig["iterations"],
                    len(dig["digest"])) == dig["digest"]:
                return True
        return False

    def unlock(self, password, progress=None):
        if not self.valid:
            return {"unlocked": False, "reason": _t("luks.usable_luks_header")}
        if self.refusal:
            return {"unlocked": False, "reason": self.refusal}
        if not password:
            return {"unlocked": False, "reason": _t("luks.password_supplied")}
        # A passphrase is bytes to LUKS: typed text is taken as UTF-8, the
        # way cryptsetup reads it from a terminal, and bytes (a key file, or
        # a passphrase that is not text) are used as they are.
        if not isinstance(password, bytes):
            password = password.encode("utf-8")
        if self.version == 2:
            return self._unlock_v2(password, progress)
        active = [s for s in self.slots if s.active]
        if not active:
            return {"unlocked": False,
                    "reason": _t("luks.every_key_slot_volume")}
        for n, slot in enumerate(active):
            if progress:
                progress(n / len(active))
            try:
                mk = self._try_slot_v1(slot, password)
            except Unsupported as exc:
                return {"unlocked": False, "reason": str(exc)}
            if mk is not None:
                self.master_key = mk
                if progress:
                    progress(1.0)
                return {"unlocked": True, "slot": slot.index,
                        "encryption": "%s-%s" % (self.cipher_name,
                                                 self.cipher_mode),
                        "verified": True,
                        "key_bits": self.key_bytes * 8, "reason": None}
        if progress:
            progress(1.0)
        return {"unlocked": False,
                "reason": _t("luks.incorrect_password_all_d")
                          % (len(active), "" if len(active) == 1 else "s")}

    def _try_slot_v1(self, slot, password):
        pk = hashlib.pbkdf2_hmac(self.hash_spec, password,
                                 slot.salt, slot.iterations, self.key_bytes)
        material = self.source.read_at(slot.offset * SECTOR,
                                       self.key_bytes * slot.stripes)
        if len(material) < self.key_bytes * slot.stripes:
            raise Unsupported(_t("luks.key_material_slot_d")
                              % slot.index)
        split = _decrypt_region(self.cipher_name, self.cipher_mode, pk, material)
        mk = af_merge(split, self.key_bytes, slot.stripes, self.hash_spec)
        digest = hashlib.pbkdf2_hmac(self.hash_spec, mk, self.mk_salt,
                                     self.mk_iter, len(self.mk_digest))
        return mk if digest == self.mk_digest else None

    def _unlock_v2(self, password, progress=None):
        active = [s for s in self.slots if s.active]
        if not active:
            return {"unlocked": False,
                    "reason": _t("luks.every_key_slot_volume")}
        pbkdf2 = [s for s in active if s.kdf_type == "pbkdf2"]
        slow = [s for s in active if s.kdf_type.startswith("argon2")]
        unknown = [s for s in active
                   if s.kdf_type not in ("pbkdf2",)
                   and not s.kdf_type.startswith("argon2")]
        for s in unknown:
            self.findings.append(_t("luks.kdf_slot_d_unsupported")
                                 % (s.index, s.kdf_type))
        ordered = pbkdf2 + slow
        total = len(ordered)
        for n, slot in enumerate(ordered):
            if progress:
                scaled = lambda frac, n=n: progress(
                    (n + frac) / total)
            else:
                scaled = None
            try:
                mk = self._try_slot_v2(slot, password, scaled)
            except argon2.OutOfMemory as exc:
                return {"unlocked": False, "reason": str(exc)}
            except Unsupported as exc:
                return {"unlocked": False, "reason": str(exc)}
            if mk is not None:
                self.master_key = mk
                if progress:
                    progress(1.0)
                return {"unlocked": True, "slot": slot.index,
                        "encryption": "%s-%s" % (self.cipher_name,
                                                 self.cipher_mode),
                        "verified": True,
                        "key_bits": self.key_bytes * 8, "reason": None}
        if progress:
            progress(1.0)
        return {"unlocked": False,
                "reason": _t("luks.incorrect_password_all_d")
                          % (len(ordered), ""
                             if len(ordered) == 1 else "s")}

    def _try_slot_v2(self, slot, password, progress=None):
        cached = self._slot_cache.get((slot.index, password))
        if cached is not None:
            return cached
        kdf = slot.kdf_params
        # key_size is in bytes, in the keyslot and in its area alike (LUKS2
        # On-Disk Format, and what cryptsetup writes: 64 for AES-XTS-256).
        key_len = slot.area.get("key_size") or slot.key_bytes
        if slot.kdf_type == "pbkdf2":
            pk = hashlib.pbkdf2_hmac(kdf.get("hash") or "sha256",
                                     password, slot.salt,
                                     slot.iterations, key_len)
        else:
            pk = argon2.derive(password, slot.salt,
                               t=int(kdf.get("time") or 0),
                               m_kib=int(kdf.get("memory") or 0),
                               p=int(kdf.get("cpus") or 0),
                               out_len=key_len, kind=slot.kdf_type,
                               progress=progress)
        area = slot.area
        material = self.source.read_at(area["offset"], area["size"])
        if len(material) < area["size"]:
            raise Unsupported(_t("luks.key_material_slot_d") % slot.index)
        mode = area["encryption"]
        if mode.startswith("aes-"):
            mode = mode[len("aes-"):]
            cipher = self.cipher_name
        else:
            cipher, mode = mode.split("-", 1)
        # The key material is encrypted as its own little volume: sector
        # numbers for the IV start at 0 at the area's start, as in LUKS1.
        split = _decrypt_region(cipher, mode, pk, material, 0, 512)
        mk = af_merge(split, slot.key_bytes, slot.af["stripes"],
                      slot.af["hash"])
        dig = slot.digest
        if not dig:
            self.findings.append(_t("luks.no_digest_slot") % slot.index)
            return None
        check = hashlib.pbkdf2_hmac(dig["hash"], mk, dig["salt"],
                                    dig["iterations"], len(dig["digest"]))
        if check != dig["digest"]:
            return None
        self._slot_cache[(slot.index, password)] = mk
        return mk

    @property
    def plaintext_size(self):
        """Bytes of decrypted data: the payload, from its offset to the end
        of the volume (or as long as a LUKS2 segment of fixed size says)."""
        rest = max(0, (self.size or 0) - (getattr(self, "payload_offset", 0)
                                          or 0))
        fixed = getattr(self, "segment_size", None)
        return min(rest, fixed) if fixed else rest

    def place(self, offset):
        """Where a byte of the decrypted volume is in the encrypted one, and
        how many follow it there."""
        left = self.plaintext_size - offset
        return (self.payload_offset + offset, left) if left > 0 else None

    def read(self, offset, length):
        if not self.master_key:
            raise Unsupported(_t("bitlocker.volume_locked"))
        ss = self.sector_size
        start = offset - (offset % ss)
        n = ((offset + length) - start + ss - 1) // ss
        raw = self.source.read_at(self.payload_offset + start, n * ss)
        plain = _decrypt_region(self.cipher_name, self.cipher_mode,
                                self.master_key, raw,
                                start // SECTOR + getattr(self, "iv_tweak", 0),
                                ss)
        head = offset - start
        return plain[head:head + length]


    def info(self):
        active = [s for s in self.slots if s.active]
        return {
            "type": "luks", "valid": self.valid, "version": self.version,
            "uuid": getattr(self, "uuid", None),
            "encryption": "%s-%s" % (getattr(self, "cipher_name", "?"),
                                     getattr(self, "cipher_mode", "?")),
            "hash": getattr(self, "hash_spec", None),
            "key_bits": getattr(self, "key_bytes", 0) * 8,
            "payload_offset": getattr(self, "payload_offset", 0),
            "slots": [s.info() for s in self.slots],
            "active_slots": len(active),
            "recoverable": bool(active) and not self.refusal,
            "accepts": ["password"] if active and not self.refusal else [],
            "findings": self.findings + (
                [] if active else
                ["No key slot on this volume holds a key. It cannot be "
                 "unlocked by any password."]),
        }

def _b64(s):
    import base64
    try:
        pad = "=" * (-len(s) % 4)
        return base64.b64decode(s + pad)
    except Exception:
        return b""
