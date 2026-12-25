"""FileVault 2 on Core Storage: the volume encryption of Mac OS X 10.7 to
macOS 10.12, and of later Macs that kept an HFS+ boot volume.

The layout follows the libfvde format notes ("FileVault Drive Encryption
(FVDE)", Joachim Metz) and was checked against libfvde itself (see
tests/crosscheck_more.py). In short:

* The physical volume header (512 bytes at the start of the partition)
  holds the block size, where the four metadata copies are, a 128-bit
  "key data" and the physical volume UUID.
* The newest metadata copy (largest transaction) points at the encrypted
  metadata: 8 KiB blocks, AES-XTS with the key data as key 1, the
  physical volume UUID as key 2 and the block's index as the tweak.
* The encrypted metadata holds each logical volume's plist (name, size,
  family UUID), its segments (where its blocks sit on the physical
  volume) and the encryption context: for every user and the recovery
  key a PBKDF2-SHA256 salt and count and an RFC 3394-wrapped key
  encrypting key, and the volume key wrapped under that.
* Sector n of the logical volume is AES-XTS-128 with the volume key as key
  1, SHA-256(volume key + family UUID)[:16] as key 2, and n as the tweak.

A system volume keeps its encryption context in EncryptedRoot.plist.wipekey
on the Recovery HD partition instead; that file is AES-XTS with the key
data as key 1, zeros as key 2 and the whole file as one unit.
"""

import base64
import hashlib
import re
import struct
import uuid
import zlib

from .crypto import aes

from .text import t as _t

SIGNATURE = b"CS"
SECTOR = 512
META_BLOCK = 8192
WRAP_IV = b"\xa6" * 8

LV_FAMILY = "com.apple.corestorage.lv.familyUUID"
LV_NAME = "com.apple.corestorage.lv.name"
LV_SIZE = "com.apple.corestorage.lv.size"
LV_UUID = "com.apple.corestorage.lv.uuid"
LV_HINT = "com.apple.corestorage.lv.contenthint"
CONTEXT = "com.apple.corestorage.lvf.encryption.context"

# Paths, on the Recovery HD partition, of the system volume's encryption
# context. The boot folder's letter varies between releases.
WIPEKEY = "System/Library/Caches/com.apple.corestorage/EncryptedRoot.plist.wipekey"


class Unsupported(Exception):
    pass


def looks_like_corestorage(head):
    """A Core Storage physical volume header: version 1, block type 0x10
    and "CS" at offset 88."""
    return (len(head) >= 512 and head[88:90] == SIGNATURE
            and head[8:12] == b"\x01\x00\x10\x00")


def _crc32c_weak(data, seed=0xFFFFFFFF):
    """CRC-32C as Core Storage keeps it: started from the stored initial
    value and not inverted at the end."""
    crc = seed
    for b in data:
        crc = _CRC32C[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def _make_crc_table():
    poly = 0x82F63B78
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        table.append(c)
    return table


_CRC32C = _make_crc_table()


def _guid(b):
    return str(uuid.UUID(bytes=bytes(b)))


# --- Core Storage's XML ---------------------------------------------------
#
# Core Storage writes plists without a header, with ID/IDREF references and
# sized hexadecimal integers (<integer size="32">0x1</integer>). Neither
# plistlib nor a general XML parser is needed for that: the grammar is
# small, and a tokenizer of our own refuses entity declarations outright.

_TOKEN = re.compile(rb"<(/?)([A-Za-z]+)((?:\s+[A-Za-z]+=\"[^\"]*\")*)\s*(/?)>")
_ATTR = re.compile(rb"([A-Za-z]+)=\"([^\"]*)\"")


class PlistError(ValueError):
    pass


def parse_plist(data):
    """Parse a Core Storage or Apple XML plist into Python values. <data>
    becomes bytes, <integer> int (decimal or 0x hex), <true/> and <false/>
    bool. References resolve to the value carrying that ID."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = bytes(data).split(b"\x00", 1)[0]
    if b"<!ENTITY" in data:
        raise PlistError("entity declarations are not allowed")
    ids = {}
    pos = [0]
    tokens = []
    i = 0
    for m in _TOKEN.finditer(data):
        if m.start() > i:
            tokens.append(("text", data[i:m.start()]))
        tokens.append(("tag", m))
        i = m.end()
    if i < len(data):
        tokens.append(("text", data[i:]))

    def nxt():
        while pos[0] < len(tokens):
            kind, v = tokens[pos[0]]
            pos[0] += 1
            if kind == "tag":
                return v
        return None

    def text_until(name):
        out = b""
        while pos[0] < len(tokens):
            kind, v = tokens[pos[0]]
            pos[0] += 1
            if kind == "text":
                out += v
                continue
            if v.group(1) == b"/" and v.group(2) == name:
                return _unescape(out)
            raise PlistError("unexpected <%s> in <%s>"
                             % (v.group(2).decode(), name.decode()))
        raise PlistError("unterminated <%s>" % name.decode())

    def value(tag, depth=0):
        if depth > 64:
            raise PlistError("nested too deeply")
        name = tag.group(2)
        attrs = dict(_ATTR.findall(tag.group(3) or b""))
        empty = tag.group(4) == b"/"
        if name == b"reference" or b"IDREF" in attrs:
            # Core Storage writes a repeated value as an empty element of
            # its own type carrying IDREF, e.g. <string IDREF="1"/>.
            ref = attrs.get(b"IDREF")
            if not empty and name != b"reference":
                text_until(name)
            if ref not in ids:
                raise PlistError("reference to unknown ID")
            return ids[ref]
        if name in (b"plist",):
            inner = nxt()
            v = value(inner, depth + 1) if inner is not None and \
                inner.group(1) != b"/" else None
            return v
        if name == b"dict":
            out = {}
            if b"ID" in attrs:
                ids[attrs[b"ID"]] = out
            if empty:
                return out
            while True:
                t = nxt()
                if t is None:
                    raise PlistError("unterminated <dict>")
                if t.group(1) == b"/":
                    return out
                if t.group(2) != b"key":
                    raise PlistError("expected <key>")
                k = text_until(b"key").decode("utf-8", "replace")
                vt = nxt()
                if vt is None or vt.group(1) == b"/":
                    raise PlistError("key without value")
                out[k] = value(vt, depth + 1)
        if name == b"array":
            out = []
            if b"ID" in attrs:
                ids[attrs[b"ID"]] = out
            if empty:
                return out
            while True:
                t = nxt()
                if t is None:
                    raise PlistError("unterminated <array>")
                if t.group(1) == b"/":
                    return out
                out.append(value(t, depth + 1))
        if name in (b"true", b"false"):
            v = name == b"true"
            if not empty:
                text_until(name)
        else:
            raw = b"" if empty else text_until(name)
            if name == b"string":
                v = raw.decode("utf-8", "replace")
            elif name == b"integer":
                s = raw.strip().decode("ascii", "replace")
                try:
                    v = int(s, 16) if s.lower().startswith(("0x", "-0x")) \
                        else int(s or "0")
                except ValueError:
                    raise PlistError("bad integer %r" % s)
            elif name == b"data":
                v = base64.b64decode(b"".join(raw.split()) + b"==="[
                    :(-len(b"".join(raw.split())) % 4)])
            elif name == b"real":
                v = float(raw.strip() or 0)
            elif name == b"date":
                v = raw.decode("ascii", "replace")
            else:
                raise PlistError("unknown element <%s>" % name.decode())
        if b"ID" in attrs:
            ids[attrs[b"ID"]] = v
        return v

    first = nxt()
    while first is not None and first.group(2) not in (
            b"dict", b"plist", b"array"):
        first = nxt()
    if first is None:
        raise PlistError("no plist content")
    return value(first)


def _unescape(b):
    return (b.replace(b"&lt;", b"<").replace(b"&gt;", b">")
            .replace(b"&quot;", b"\"").replace(b"&apos;", b"'")
            .replace(b"&amp;", b"&"))


# --- Keys -----------------------------------------------------------------

def aes_unwrap(kek, wrapped):
    """RFC 3394 key unwrap. Returns (iv, key); the caller checks the IV."""
    n = len(wrapped) // 8 - 1
    if n < 1 or len(wrapped) % 8:
        raise ValueError("wrapped key is not a multiple of 8 bytes")
    c = kek if isinstance(kek, aes.AES) else aes.AES(bytes(kek))
    a = wrapped[:8]
    r = [wrapped[8 * (i + 1):8 * (i + 2)] for i in range(n)]
    for j in range(5, -1, -1):
        for i in range(n, 0, -1):
            t = n * j + i
            a = (struct.unpack(">Q", a)[0] ^ t).to_bytes(8, "big")
            b = c.decrypt_block(a + r[i - 1])
            a, r[i - 1] = b[:8], b[8:]
    return a, b"".join(r)


def decrypt_wipekey(data, key_data):
    """EncryptedRoot.plist.wipekey: AES-XTS, the volume header's key data as
    key 1, zeros as key 2, tweak 0, the whole file as one unit."""
    data = bytes(data)
    if len(data) < 16:
        raise Unsupported(_t("filevault.wipekey_short"))
    return aes.xts_decrypt(bytes(key_data), bytes(16), 0, data)


class CryptoUser:
    def __init__(self, d):
        self.ident = d.get("UserIdent")
        self.kek_ident = d.get("KeyEncryptingKeyIdent")
        self.hint = d.get("PassphraseHint") or None
        self.full_name = d.get("UserFullName") or None
        self.user_type = d.get("UserType")
        raw = d.get("PassphraseWrappedKEKStruct")
        self.wrapped = raw if isinstance(raw, bytes) and len(raw) >= 172 \
            else None
        self.salt = self.wrapped_kek = None
        self.iterations = 0
        if self.wrapped:
            vt, vs = struct.unpack_from("<II", raw, 0)
            if vt == 3 and vs == 16:
                self.salt = raw[8:24]
            vt, vs = struct.unpack_from("<II", raw, 24)
            if vt == 0x10 and vs == 24:
                self.wrapped_kek = raw[32:56]
            self.iterations = struct.unpack_from("<I", raw, 168)[0]
        self.external = "ExternalKeyProps" in d

    @property
    def usable(self):
        return bool(self.salt and self.wrapped_kek and self.iterations)

    @property
    def kind(self):
        # The recovery key's user has no name and the well-known type
        # 0x10060002 on system volumes; a removable volume's only user is
        # its passphrase. Both take a passphrase the same way.
        if self.user_type in (0x10060002,):
            return "recovery"
        return "password"

    def info(self):
        return {"user": self.ident, "kind": self.kind,
                "name": self.full_name, "hint": self.hint,
                "iterations": self.iterations, "usable": self.usable,
                "icloud": self.external,
                "user_type": ("0x%08x" % self.user_type)
                if isinstance(self.user_type, int) else None}


class Context:
    """An encryption context plist: its users and wrapped volume keys."""

    def __init__(self, d, source):
        self.source = source
        self.users = [CryptoUser(u) for u in d.get("CryptoUsers") or []
                      if isinstance(u, dict)]
        self.volume_keys = []
        for w in d.get("WrappedVolumeKeys") or []:
            if not isinstance(w, dict):
                continue
            raw = w.get("KEKWrappedVolumeKeyStruct")
            if isinstance(raw, bytes) and len(raw) >= 32:
                vt, vs = struct.unpack_from("<II", raw, 0)
                if vt == 2 and vs == 24:
                    self.volume_keys.append(
                        (w.get("KeyEncryptingKeyIdent"),
                         w.get("BlockAlgorithm"), raw[8:32]))
        conv = d.get("ConversionInfo") or {}
        self.conversion = conv.get("ConversionStatus") if \
            isinstance(conv, dict) else None
        self.updated = d.get("LastUpdateTime")

    def unlock(self, passphrase, progress=None):
        """Try the passphrase against every user. Returns (vmk, user) or
        (None, None). The RFC 3394 integrity value checks both steps."""
        users = [u for u in self.users if u.usable]
        for n, u in enumerate(users):
            if progress:
                progress(n / max(1, len(users)))
            pk = hashlib.pbkdf2_hmac("sha256", passphrase, u.salt,
                                     u.iterations, 16)
            iv, kek = aes_unwrap(pk, u.wrapped_kek)
            if iv != WRAP_IV:
                continue
            vmk = self.vmk_from_kek(kek, u.kek_ident)
            if vmk is not None:
                return vmk, u
        return None, None

    def vmk_from_kek(self, kek, ident=None):
        keys = sorted(self.volume_keys,
                      key=lambda k: (k[0] != ident, k[1] != "AES-XTS"))
        for _ident, _alg, wrapped in keys:
            iv, vmk = aes_unwrap(kek, wrapped)
            if iv == WRAP_IV:
                return vmk
        return None


# --- The volume -------------------------------------------------------------

class LogicalVolume:
    def __init__(self, oid):
        self.oid = oid
        self.plist = {}
        self.segments = []
        self.base = 0
        self.oid_0305 = 0
        self.oid_0505 = 0

    @property
    def size(self):
        v = self.plist.get(LV_SIZE)
        return v if isinstance(v, int) else 0

    @property
    def family(self):
        v = self.plist.get(LV_FAMILY)
        try:
            return uuid.UUID(v).bytes if v else None
        except ValueError:
            return None


class CoreStorage:
    """One Core Storage physical volume and the encrypted logical volume on
    it, read with the same interface as a BitLocker or LUKS volume."""

    def __init__(self, source, size=None):
        self.source = source
        self.size = size if size is not None else getattr(source, "size", 0)
        self.valid = False
        self.findings = []
        self.volume_key = None
        self.tweak_key = None
        self.context = None
        self.lv = None
        self.lvs = []
        self.encrypted = True
        self.wipekey_used = None
        self._keys = None
        try:
            self._parse()
        except Unsupported as exc:
            self.findings.append(str(exc))
        except (struct.error, ValueError, IndexError, PlistError) as exc:
            self.findings.append(_t("filevault.metadata_unreadable") % exc)

    # header and plain metadata
    def _parse(self):
        head = self.source.read_at(0, 512)
        if not looks_like_corestorage(head):
            return
        stored, seed = struct.unpack_from("<II", head, 0)
        if _crc32c_weak(head[8:512], seed) != stored:
            self.findings.append(_t("filevault.header_checksum"))
        self.bytes_per_sector = struct.unpack_from("<I", head, 48)[0] or SECTOR
        self.pv_size = struct.unpack_from("<Q", head, 64)[0]
        self.block_size = struct.unpack_from("<I", head, 96)[0]
        self.metadata_size = struct.unpack_from("<I", head, 100)[0]
        blocks = struct.unpack_from("<4Q", head, 104)
        key_size, self.method = struct.unpack_from("<II", head, 168)
        self.key_data = head[176:176 + min(16, key_size or 16)]
        self.pv_uuid = head[304:320]
        self.vg_uuid = head[320:336]
        if not self.block_size or self.block_size % SECTOR:
            raise Unsupported(_t("filevault.bad_block_size") % self.block_size)
        if self.method != 2:
            raise Unsupported(_t("filevault.method_unsupported") % self.method)

        best = None
        for b in blocks:
            if not b:
                continue
            try:
                m = self._read_metadata(b * self.block_size)
            except (struct.error, ValueError, IndexError):
                m = None
            if m and (best is None or m["txid"] > best["txid"]):
                best = m
        if best is None:
            raise Unsupported(_t("filevault.no_metadata"))
        self.metadata = best
        self.vg_plist = best.get("plist") or {}
        pvs = self.vg_plist.get("com.apple.corestorage.lvg.physicalVolumes")
        if isinstance(pvs, list) and len(pvs) > 1:
            # A Fusion Drive: the logical volume spans an SSD and a hard
            # disk, each its own partition, possibly its own image.
            raise Unsupported(_t("filevault.multi_pv") % len(pvs))
        self._read_encrypted_metadata()
        self.valid = self.lv is not None

    def _read_metadata(self, offset):
        size = self.metadata_size or META_BLOCK
        data = self.source.read_at(offset, min(size, 1 << 22))
        if len(data) < 512:
            return None
        version, btype = struct.unpack_from("<HH", data, 8)
        if version != 1 or btype != 0x11:
            return None
        txid = struct.unpack_from("<Q", data, 16)[0]
        body = data[64:]
        vgd, xml_off, xml_size = struct.unpack_from("<III", body, 156)
        if vgd < 248 or vgd >= len(data):
            return None
        em_size, = struct.unpack_from("<Q", data, vgd + 8)
        em1, em2 = struct.unpack_from("<QQ", data, vgd + 32)
        plist = {}
        if 248 <= xml_off < len(data) and xml_size:
            try:
                plist = parse_plist(data[xml_off:xml_off + xml_size])
            except PlistError:
                plist = {}
        return {"txid": txid, "offset": offset,
                "encrypted_size": em_size * self.block_size,
                "encrypted": [(em1 & 0xFFFFFFFFFFFF) * self.block_size,
                              (em2 & 0xFFFFFFFFFFFF) * self.block_size],
                "encrypted_pv": [em1 >> 48, em2 >> 48],
                "plist": plist if isinstance(plist, dict) else {}}

    # encrypted metadata
    def _metadata_blocks(self, offset, size):
        k1 = aes.AES(bytes(self.key_data))
        k2 = aes.AES(bytes(self.pv_uuid))
        size = min(size, max(0, self.size - offset))
        for i in range(size // META_BLOCK):
            raw = self.source.read_at(offset + i * META_BLOCK, META_BLOCK)
            if len(raw) < META_BLOCK or not any(raw):
                break
            yield aes.xts_decrypt(k1, k2, i, raw)

    def _read_encrypted_metadata(self):
        m = self.metadata
        last = None
        for copy, off in enumerate(m["encrypted"]):
            if m["encrypted_pv"][copy] != 0 or not off:
                continue
            try:
                self._walk_encrypted(off, m["encrypted_size"])
            except (struct.error, ValueError, IndexError, PlistError) as exc:
                last = exc
                continue
            if self.lv is not None:
                if copy:
                    self.findings.append(_t("filevault.metadata_copy2"))
                return
        if last is not None:
            raise last
        raise Unsupported(_t("filevault.no_logical_volume"))

    def _walk_encrypted(self, offset, size):
        latest = {}      # (type, oid) -> (txid, order, body)
        order = 0
        wiped = 0
        for block in self._metadata_blocks(offset, size):
            order += 1
            if block[:8] == b"LVFwiped":
                wiped += 1
                continue
            stored, seed = struct.unpack_from("<II", block, 0)
            version, btype = struct.unpack_from("<HH", block, 8)
            if version != 1:
                continue
            if _crc32c_weak(block[8:META_BLOCK], seed) != stored:
                continue
            txid, oid = struct.unpack_from("<QQ", block, 16)
            key = (btype, oid)
            if key not in latest or latest[key][0] <= txid:
                latest[key] = (txid, order, block[64:])
        self.wiped_blocks = wiped
        if not latest:
            raise Unsupported(_t("filevault.metadata_wrong_key"))

        def get(btype, oid):
            got = latest.get((btype, oid))
            return got[2] if got else None

        # Logical volumes: one 0x001a block each.
        lvs = []
        for (btype, oid), (_tx, order, body) in sorted(
                latest.items(), key=lambda kv: kv[1][1]):
            if btype != 0x1A:
                continue
            lv_oid, o305 = struct.unpack_from("<QQ", body, 0)
            o505, = struct.unpack_from("<Q", body, 48)
            csize, usize, xoff, xsize = struct.unpack_from("<IIII", body, 56)
            lv = LogicalVolume(lv_oid)
            lv.oid_0305, lv.oid_0505 = o305, o505
            if csize != usize:
                raise Unsupported(_t("filevault.lv_plist_compressed"))
            if 72 + 64 <= xoff < META_BLOCK:
                lv.plist = parse_plist(body[xoff - 64:xoff - 64 + xsize])
            seg = get(0x0305, o305)
            if seg is not None:
                n, = struct.unpack_from("<I", seg, 0)
                n = min(n, (len(seg) - 8) // 40)
                for i in range(n):
                    e = seg[8 + 40 * i:48 + 40 * i]
                    lblock, = struct.unpack_from("<Q", e, 8)
                    count, = struct.unpack_from("<I", e, 16)
                    pblock, = struct.unpack_from("<Q", e, 32)
                    if pblock >> 48:
                        raise Unsupported(_t("filevault.multi_pv") % 2)
                    lv.segments.append((lblock, count, pblock))
                lv.segments.sort()
            base = get(0x0505, o505) if o505 else None
            if base is not None:
                n, = struct.unpack_from("<I", base, 0)
                if n:
                    pblock, = struct.unpack_from("<Q", base, 16)
                    lv.base = pblock & 0xFFFFFFFFFFFF
            lvs.append(lv)
        self.lvs = lvs
        # Prefer the volume with a family UUID and data, newest first.
        lvs = [lv for lv in lvs if lv.segments and lv.size]
        if not lvs:
            return
        if len(lvs) > 1:
            self.findings.append(_t("filevault.many_lvs") % len(lvs))
        self.lv = lvs[-1]

        # Encryption context: 0x0019, possibly zlib-compressed and carried
        # on in 0x0024 blocks.
        ctx_blocks = [(v[1], k[1], v[2]) for k, v in latest.items()
                      if k[0] == 0x19]
        lvf = None
        for _order, _oid, body in sorted(ctx_blocks, reverse=True):
            nxt_oid, = struct.unpack_from("<Q", body, 32)
            csize, usize, xoff, xsize = struct.unpack_from("<IIII", body, 40)
            if not (80 + 64 <= xoff < META_BLOCK):
                continue
            data = bytes(body[xoff - 64:xoff - 64 + xsize])
            seen = set()
            while csize != usize and len(data) < csize and nxt_oid \
                    and nxt_oid not in seen:
                seen.add(nxt_oid)
                more = get(0x24, nxt_oid)
                if more is None:
                    break
                nxt_oid, part = struct.unpack_from("<QI", more, 0)
                data += bytes(more[16:16 + part])
            if csize != usize:
                try:
                    data = zlib.decompress(data[:csize])
                except zlib.error:
                    continue
            try:
                got = parse_plist(data)
            except PlistError:
                continue
            if isinstance(got, dict):
                lvf = got
                break
        self.lvf = lvf or {}
        ctx = self.lvf.get(CONTEXT)
        if isinstance(ctx, dict):
            self.context = Context(ctx, "metadata")
            status = self.lvf.get(
                "com.apple.corestorage.lvf.encryption.status")
            etype = self.lvf.get("com.apple.corestorage.lvf.encryption.type")
            if etype == "None" or (not self.context.users and all(
                    alg == "None" for _i, alg, _w in self.context.volume_keys)):
                self.encrypted = False
            if status == "Unlocked" and etype == "None":
                self.encrypted = False

    # unlocking
    @property
    def unlocked(self):
        return self.valid and (self.volume_key is not None
                               or not self.encrypted)

    def set_wipekey(self, data):
        """Use an EncryptedRoot.plist.wipekey (from the Recovery HD) as the
        encryption context. Returns True if it decrypted to a plist."""
        if not self.valid:
            return False
        try:
            plain = decrypt_wipekey(data, self.key_data)
            got = parse_plist(plain)
        except (Unsupported, PlistError, ValueError):
            return False
        if not isinstance(got, dict) or "CryptoUsers" not in got:
            return False
        self.context = Context(got, "wipekey")
        self.encrypted = True
        self.wipekey_used = True
        return True

    def unlock(self, password, progress=None):
        if not self.valid:
            return {"unlocked": False,
                    "reason": (self.findings or
                               [_t("filevault.no_logical_volume")])[-1]}
        if not self.encrypted:
            return {"unlocked": True, "encryption": "none",
                    "verified": True, "reason": None}
        if self.context is None:
            return {"unlocked": False,
                    "reason": _t("filevault.no_context")}
        if not password:
            return {"unlocked": False, "reason": _t("luks.password_supplied")}
        if not isinstance(password, bytes):
            password = password.encode("utf-8")
        vmk, user = self.context.unlock(password, progress)
        if progress:
            progress(1.0)
        if vmk is None:
            n = len([u for u in self.context.users if u.usable])
            return {"unlocked": False,
                    "reason": _t("filevault.incorrect_password") % (
                        n, "" if n == 1 else "s")}
        self._set_key(vmk)
        return {"unlocked": True, "protector": "%s (%s)" % (
                    user.kind, user.full_name or user.ident or "?"),
                "encryption": "AES-XTS 128", "verified": True,
                "key_bits": 128, "reason": None}

    def _set_key(self, vmk):
        fam = self.lv.family
        if fam is None:
            raise Unsupported(_t("filevault.no_family"))
        self.volume_key = bytes(vmk)
        self.tweak_key = hashlib.sha256(self.volume_key + fam).digest()[:16]
        self._keys = (aes.AES(self.volume_key), aes.AES(self.tweak_key))

    def export_key(self):
        return self.volume_key

    def restore_key(self, key):
        """Unlock from a key kept by an earlier unlock. Core Storage keeps no
        digest of the volume key, so the key is checked by decrypting the
        start of the volume and looking for a filesystem there."""
        if not self.valid or not key or len(key) != 16:
            return False
        prev = (self.volume_key, self.tweak_key, self._keys)
        self._set_key(bytes(key))
        if self._looks_decrypted():
            return True
        self.volume_key, self.tweak_key, self._keys = prev
        return False

    def _looks_decrypted(self):
        try:
            d = self.read(0, 2048)
        except Exception:
            return False
        return d[1024:1026] in (b"H+", b"HX") or d[32:36] == b"NXSB" or \
            d[3:11] in (b"NTFS    ", b"EXFAT   ")

    # reading
    @property
    def plaintext_size(self):
        return self.lv.size if self.lv else 0

    def _extent(self, lblock):
        """(physical block, blocks left in the segment) for a logical block,
        or (None, blocks to the next segment) in a hole."""
        nxt = None
        for start, count, pblock in self.lv.segments:
            if start <= lblock < start + count:
                return self.lv.base + pblock + (lblock - start), \
                    start + count - lblock
            if start > lblock and (nxt is None or start < nxt):
                nxt = start
        return None, (nxt - lblock) if nxt is not None else 1

    def place(self, offset):
        """Where a byte of the logical volume is in the partition, and how
        many follow it there; None for the place of one in a hole."""
        if not 0 <= offset < self.plaintext_size:
            return None
        lblock, within = divmod(offset, self.block_size)
        pblock, left = self._extent(lblock)
        left = min(left * self.block_size - within,
                   self.plaintext_size - offset)
        if pblock is None:
            return None, left
        return pblock * self.block_size + within, left

    def read(self, offset, length):
        if not self.unlocked:
            raise Unsupported(_t("bitlocker.volume_locked"))
        end = min(offset + length, self.plaintext_size)
        if offset >= end:
            return b""
        ss = self.bytes_per_sector
        bs = self.block_size
        start = offset - offset % ss
        out = bytearray()
        pos = start
        while pos < end:
            lblock, inblock = divmod(pos, bs)
            pblock, left = self._extent(lblock)
            run = min(left * bs - inblock, end - pos + (-(end - pos)) % ss)
            if pblock is None:
                out += bytes(run)
            else:
                raw = self.source.read_at(pblock * bs + inblock, run)
                if len(raw) < run:
                    raw += bytes(run - len(raw))
                if self.encrypted:
                    k1, k2 = self._keys
                    first = pos // ss
                    for i in range(0, run, ss):
                        out += aes.xts_decrypt(k1, k2, first + i // ss,
                                               raw[i:i + ss])
                else:
                    out += raw
            pos += run
        head = offset - start
        return bytes(out[head:head + (end - offset)])

    def info(self):
        lv = self.lv
        ctx = self.context
        users = [u.info() for u in ctx.users] if ctx else []
        usable = [u for u in (ctx.users if ctx else []) if u.usable]
        findings = list(self.findings)
        if self.valid and self.encrypted and ctx is None:
            findings.append(_t("filevault.no_context"))
        if ctx is not None and ctx.conversion and \
                ctx.conversion not in ("Complete", "NoConversion"):
            findings.append(_t("filevault.converting") % ctx.conversion)
        return {
            "type": "filevault",
            "valid": self.valid,
            "encryption": ("AES-XTS 128" if self.encrypted else "none"),
            "key_bits": 128 if self.encrypted else 0,
            "encrypted": self.encrypted,
            "volume_group": self.vg_plist.get(
                "com.apple.corestorage.lvg.name")
            if hasattr(self, "vg_plist") else None,
            "physical_volume_uuid": _guid(self.pv_uuid)
            if hasattr(self, "pv_uuid") else None,
            "logical_volume": {
                "name": lv.plist.get(LV_NAME), "uuid": lv.plist.get(LV_UUID),
                "family_uuid": lv.plist.get(LV_FAMILY),
                "content": lv.plist.get(LV_HINT), "size": lv.size,
                "segments": len(lv.segments)} if lv else None,
            "context": ctx.source if ctx else None,
            "conversion": ctx.conversion if ctx else None,
            "users": users,
            "recoverable": bool(usable) or not self.encrypted,
            "accepts": sorted({u.kind for u in usable}) or (
                [] if not self.encrypted else []),
            "findings": findings,
        }
