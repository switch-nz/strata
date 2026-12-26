import hashlib
import struct
import uuid
import zlib

from .crypto import aes, ccm

from .text import t as _t

STRETCH_ROUNDS = 0x100000

SIGNATURE = b"-FVE-FS-"

GUID_WIN7 = uuid.UUID("{4967d63b-2e29-4ad8-8399-f6a339e3d001}")
# "Used disk space only" encryption (Encrypt-on-Write, Windows 8 and later).
# BitLocker To Go uses GUID_WIN7, like a fixed disk (libbde's format notes).
# On a removable drive it can lie elsewhere: Windows leaves a plain FAT volume
# to be seen, holding its reader program, with the identifier in the boot code.
TO_GO_GUID = 0x1A8
TO_GO_OFFSETS = 0x1B8
GUID_EOW = uuid.UUID("{92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8}")
EOW_SIGNATURE = b"FVE-EOW\x00"
EOW_MAP_SIGNATURE = b"FVE-EOWBM\x00"
EOW_RECORD_SIGNATURE = b"FVE-EOWBR\x00"

ENCRYPTION_METHODS = {
    0x8000: ("AES-CBC 128 with Elephant diffuser", "cbc-diffuser", 16),
    0x8001: ("AES-CBC 256 with Elephant diffuser", "cbc-diffuser", 32),
    0x8002: ("AES-CBC 128", "cbc", 16),
    0x8003: ("AES-CBC 256", "cbc", 32),
    0x8004: ("AES-XTS 128", "xts", 16),
    0x8005: ("AES-XTS 256", "xts", 32),
}

PROTECTOR_TYPES = {
    # Numeric values verified against the libyal/libbde format specification
    # and cross-checked against bitlocker2john.c -- both agree TPM and
    # Startup key sit in the high byte (0x0100/0x0200), not 0x0001/0x0002 as
    # this dict originally had it, which meant a real .BEK-protected volume
    # never actually matched the "keyfile" entry below.
    0x0000: ("Clear key", "none",
             "The volume is not really protected — the key is stored beside "
             "it in the clear. This is what a volume looks like mid-encryption "
             "or with protection suspended."),
    0x0100: ("TPM", "tpm",
             "Sealed to the machine's TPM. It cannot be unlocked from an "
             "image; the chip is the secret and it did not come with the disk."),
    0x0200: ("Startup key", "keyfile",
             "Requires the .BEK startup key file, normally on a USB stick."),
    0x0500: ("TPM and PIN", "tpm",
             "Sealed to the TPM and additionally gated by a PIN. Not "
             "recoverable from an image alone."),
    0x0800: ("Recovery password", "recovery",
             "The 48-digit recovery key, in eight groups of six."),
    0x1000: ("Auto-unlock", "keyfile",
             "Unlocked automatically by another volume; the key lives in that "
             "volume's registry, not here."),
    0x2000: ("Password", "password", "A user password."),
}

ENTRY_VMK = 0x0002
ENTRY_FVEK = 0x0003
ENTRY_DESCRIPTION = 0x0007
ENTRY_AUTO_UNLOCK = 0x000B
ENTRY_VOLUME_HEADER = 0x000F
VALUE_KEY = 0x0001
VALUE_UNICODE = 0x0002
VALUE_STRETCH_KEY = 0x0003
VALUE_AES_CCM = 0x0005
VALUE_VMK = 0x0008
VALUE_EXTERNAL_KEY = 0x0009
VALUE_OFFSET_SIZE = 0x000F

class Unsupported(Exception):
    pass

def is_to_go(head):
    """Whether this is the boot sector of the FAT volume in front of a
    BitLocker To Go drive."""
    return (len(head) >= 512 and head[3:11] != SIGNATURE
            and head[TO_GO_GUID:TO_GO_GUID + 16] == GUID_WIN7.bytes_le)

def looks_like_bitlocker(head):
    return head[3:11] == SIGNATURE or is_to_go(head)

def _checksum_ok(source, offset):
    """Whether the metadata block at `offset` agrees with the CRC-32 that
    follows it. None when it has none that is known (Windows Vista)."""
    block = source.read_at(offset, 0x10000)
    if len(block) < 112 or block[:8] != SIGNATURE:
        return False
    size, version = struct.unpack_from("<HH", block, 8)
    if version != 2:
        return None
    size *= 16
    if not 112 <= size <= len(block) - 8:
        return False
    kind, want = struct.unpack_from("<HI", block, size + 2)
    if kind != 2:
        return None if kind == 1 else False
    # Of the whole block; on some volumes of Windows 7 only of as many bytes
    # as the metadata has, counted from the start of the block.
    count, = struct.unpack_from("<I", block, 64)
    return want in (zlib.crc32(block[:size]), zlib.crc32(block[:count]))


# Where metadata is looked for when nothing says where it is. Windows put the
# first copy 33 MB in, or a third of the way in, on the volumes seen.
LOOK_FIRST = 512 << 20
LOOK_THIRD = (16 << 20, 64 << 20)


def find_metadata(source):
    """(offsets of the three metadata blocks, offsets of the two maps of what
    is encrypted or None) of a volume whose first sector is lost, found by
    their signatures; None when there are none. Not for Windows Vista, whose
    metadata does not say all that the first sector does."""
    size = source.size
    third = size // 3 >> 20 << 20
    spans = [(0, min(size, LOOK_FIRST)),
             (max(LOOK_FIRST, third - LOOK_THIRD[0]),
              min(size, third + LOOK_THIRD[1]))]
    found = eow = None
    for at, end in spans:
        while at < end:
            data = source.read_at(at, min(1 << 20, end - at))
            if not data:
                break
            n = data.find(SIGNATURE) if found is None else -1
            while n >= 0 and found is None:
                if n % 512 == 0 and _checksum_ok(source, at + n):
                    places = struct.unpack_from(
                        "<3Q", source.read_at(at + n, 64), 32)
                    if at + n in places:
                        found = places
                n = data.find(SIGNATURE, n + 1)
            n = data.find(EOW_SIGNATURE) if eow is None else -1
            while n >= 0 and eow is None:
                if n % 512 == 0:
                    places = struct.unpack_from(
                        "<2Q", source.read_at(at + n, 56).ljust(56, b"\0"),
                        40)
                    if at + n in places:
                        eow = places
                n = data.find(EOW_SIGNATURE, n + 1)
            if found and eow:
                return found, eow
            at += 1 << 20
    return (found, eow) if found else None


def first_sector(source):
    """The first sector of a volume that lost it, as far as it is needed to
    read the volume, and where the metadata was found; None without any."""
    got = find_metadata(source)
    if got is None:
        return None
    places, eow = got
    raw = bytearray(512)
    raw[:3] = b"\xEB\x58\x90"
    raw[3:11] = SIGNATURE
    struct.pack_into("<HB", raw, 11, getattr(
        source, "bytes_per_sector", 512) or 512, 8)
    guid = GUID_WIN7
    if eow:
        # Windows leaves the maps behind when all is encrypted, with
        # everything in them marked. They count until then.
        trial = BitLocker.__new__(BitLocker)
        trial.source, trial.size, trial.findings = source, source.size, []
        trial._read_eow(eow)
        if trial.eow is None or any(
                not trial.eow_done(m) for m in trial.eow["maps"]):
            guid = GUID_EOW
            struct.pack_into("<2Q", raw, 0xC8, *eow)
    raw[0xA0:0xB0] = guid.bytes_le
    struct.pack_into("<3Q", raw, 0xB0, *places)
    raw[510:512] = b"\x55\xAA"
    return bytes(raw), places[0]


def _guid(b):
    return uuid.UUID(bytes_le=b)

def _filetime(v):
    import datetime
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def _entries(data, pos, end, depth=0):
    out = []
    while pos + 8 <= end and depth < 8:
        size, etype, vtype, version = struct.unpack_from("<HHHH", data, pos)
        if size < 8 or pos + size > end:
            break
        body = data[pos + 8:pos + size]
        out.append({"entry_type": etype, "value_type": vtype,
                    "version": version, "data": body})
        pos += size
    return out

def _stretch(initial, salt, progress=None):
    # This is BitLocker's own documented key-stretching algorithm (FVE
    # "chained hash"), not a scheme chosen here -- it must be reproduced
    # exactly, SHA256 and all, to unwrap a real volume's VMK. A code
    # scanner flagging bare SHA256 for password hashing doesn't apply: the
    # 2**20 chained rounds below are the actual KDF, and there is no
    # stronger substitute that would still open a real BitLocker volume.
    last = b"\x00" * 32
    step = STRETCH_ROUNDS // 100
    for i in range(STRETCH_ROUNDS):
        last = hashlib.sha256(
            last + initial + salt + struct.pack("<Q", i)).digest()
        if progress and i % step == 0:
            progress(i / STRETCH_ROUNDS)
    if progress:
        progress(1.0)
    return last

def _ccm_open(key, blob):
    if len(blob) < 12 + 16 + 8:
        raise Unsupported(_t("bitlocker.key_blob_too_short"))
    nonce, mac, body = blob[:12], blob[12:28], blob[28:]
    plain = ccm.decrypt(key, nonce, body, mac)
    if len(plain) < 12:
        raise Unsupported(_t("bitlocker.unwrapped_key_entry_too"))
    size, etype, vtype, version = struct.unpack_from("<HHHH", plain, 0)
    return plain[12:size] if 12 < size <= len(plain) else plain[12:]

def parse_bek_file(data):
    """The raw 256-bit key out of a .BEK startup-key file: a 48-byte header
    (the same shape as the volume's own FVE metadata header) followed by one
    External Key (0x0009) entry -- a key identifier GUID, a last-modified
    FILETIME, then properties holding an optional description and a Key
    (0x0001) entry, which is a 4-byte encryption-method field followed by
    the raw key bytes themselves. Returns None for anything that doesn't
    match that shape, rather than guessing."""
    if len(data) < 48:
        return None
    meta_size = struct.unpack_from("<I", data, 0)[0]
    end = min(meta_size, len(data)) if meta_size >= 48 else len(data)
    for e in _entries(data, 48, end):
        if e["value_type"] != VALUE_EXTERNAL_KEY or len(e["data"]) < 24:
            continue
        for prop in _entries(e["data"], 24, len(e["data"])):
            if prop["value_type"] == VALUE_KEY and len(prop["data"]) > 4:
                return prop["data"][4:]
    return None

AUTO_UNLOCK_KEY = "Control\\FVEAutoUnlock"

def auto_unlock_entries(hive):
    """What Windows keeps in a SYSTEM hive to open data drives by itself
    (Control\\FVEAutoUnlock): for each drive a value "Data" holding an
    External Key entry like a .BEK file's, except that its key is wrapped
    with a key in the system drive's own metadata. Seen on Windows 11; the
    layout is not in libbde's notes. One dict per drive:
    protector (the GUID of the drive's protector the key belongs to),
    changed, wrapped, path."""
    out, seen = [], set()
    root = hive.root()
    for cs in hive.subkeys(root) if root else ():
        if not cs["name"].lower().startswith("controlset"):
            continue
        path = cs["name"] + "\\" + AUTO_UNLOCK_KEY
        key = hive.open_path(path)
        for sub in hive.subkeys(key) if key else ():
            for v in hive.values(sub):
                if v["name"].lower() != "data":
                    continue
                data = hive.value_bytes(v["offset"])
                for e in _entries(data, 0, len(data)):
                    if e["value_type"] != VALUE_EXTERNAL_KEY or \
                            len(e["data"]) < 24:
                        continue
                    guid = _guid(e["data"][:16])
                    for prop in _entries(e["data"], 24, len(e["data"])):
                        if prop["value_type"] != VALUE_AES_CCM or \
                                (guid, prop["data"]) in seen:
                            continue
                        seen.add((guid, prop["data"]))
                        out.append({
                            "protector": guid, "wrapped": prop["data"],
                            "changed": _filetime(struct.unpack_from(
                                "<Q", e["data"], 16)[0]),
                            "path": path + "\\" + sub["name"]})
    return out

def _is_recovery_format(s):
    digits = "".join(c for c in s if c.isdigit())
    return len(digits) == 48 and all(c.isdigit() or c in "- " for c in s)

def _recovery_digits(s):
    groups = "".join(c if c.isdigit() else " " for c in s).split()
    if len(groups) == 1 and len(groups[0]) == 48:
        groups = [groups[0][i:i + 6] for i in range(0, 48, 6)]
    if len(groups) != 8 or any(len(g) != 6 for g in groups):
        return None
    out = bytearray()
    for g in groups:
        v = int(g)
        if v % 11:
            return None
        q = v // 11
        if q > 0xFFFF:
            return None
        out += struct.pack("<H", q)
    return bytes(out)

# Elephant diffuser (AES-CBC + diffuser, BitLocker Vista/Win7 methods
# 0x8000/0x8001) -- constants and formulas verified against Niels Ferguson's
# "AES-CBC + Elephant diffuser" whitepaper (Microsoft, 2006), section 4.
# Encrypt pipeline: plaintext XOR sector-key -> A diffuser -> B diffuser ->
# AES-CBC. Decrypt is the mirror: AES-CBC decrypt (done by the caller) ->
# B diffuser -> A diffuser -> XOR sector-key.
_DIFFUSER_A_ROT = (9, 0, 13, 0)
_DIFFUSER_B_ROT = (0, 10, 0, 25)
_DIFFUSER_A_CYCLES = 5
_DIFFUSER_B_CYCLES = 3

def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF if n else x

def _diffuser_pass(d, n, cycles, rot, near, far):
    for _ in range(cycles):
        for i in range(n):
            d[i] = (d[i] + (d[(i + near) % n]
                            ^ _rotl32(d[(i + far) % n], rot[i % 4]))) & 0xFFFFFFFF
    return d

def _sector_key(ksec, offset, sector_size):
    """Ks := E(Ksec, e(s)) || E(Ksec, e'(s)), repeated to the sector size and
    xorred into the plaintext. e(s) is the same 16-byte offset encoding used
    for the AES-CBC IV; e'(s) is the same but with its last byte forced to
    0x80 (whitepaper section 4.3)."""
    e = struct.pack("<Q", offset) + b"\x00" * 8
    e2 = e[:15] + b"\x80"
    block = ksec.encrypt_block(e) + ksec.encrypt_block(e2)
    return (block * (sector_size // len(block) + 1))[:sector_size]

def diffuser_decrypt(data, tweak_key, offset, sector_size):
    if not tweak_key:
        raise Unsupported(
            _t("bitlocker.volume_uses_elephant_diffuser"))
    n = sector_size // 4
    d = list(struct.unpack("<%dI" % n, data))
    d = _diffuser_pass(d, n, _DIFFUSER_B_CYCLES, _DIFFUSER_B_ROT, 2, 5)
    d = _diffuser_pass(d, n, _DIFFUSER_A_CYCLES, _DIFFUSER_A_ROT, -2, -5)
    ks = struct.unpack("<%dI" % n, _sector_key(tweak_key, offset, sector_size))
    return struct.pack("<%dI" % n, *(x ^ k for x, k in zip(d, ks)))

class Protector:

    def __init__(self, guid, changed, ptype, entries):
        self.guid = guid
        self.changed = changed
        self.type_id = ptype
        name, kind, note = PROTECTOR_TYPES.get(
            ptype, ("Unknown (0x%04X)" % ptype, "unknown",
                    "Unrecognised protector type."))
        self.name = name
        self.kind = kind
        self.note = note
        self.entries = entries
        self.description = None
        for e in entries:
            if e["value_type"] == VALUE_UNICODE:
                self.description = e["data"].decode("utf-16-le", "replace") \
                    .rstrip("\x00")

    @property
    def usable(self):
        return self.kind in ("password", "recovery", "none", "keyfile")

    def info(self):
        return {"guid": str(self.guid), "type": self.name, "kind": self.kind,
                "type_id": self.type_id, "note": self.note,
                "description": self.description, "changed": self.changed,
                "usable": self.usable}

class BitLocker:

    def __init__(self, source, size=None):
        self.source = source
        self.size = size if size is not None else getattr(source, "size", 0)
        self.valid = False
        self.findings = []
        self.protectors = []
        self.fvek = None
        self.method = None
        self.method_name = None
        self.mode = None
        self.key_bytes = None
        self.volume_header = None
        # On a system drive, once unlocked: the key that opens the keys it
        # keeps for data drives.
        self.auto_unlock_key = None
        self._parse()

    def _parse(self):
        head = self.source.read_at(0, 512)
        if not looks_like_bitlocker(head):
            return
        self.sector_size = struct.unpack_from("<H", head, 0x0B)[0] or 512
        self.sectors_per_cluster = head[0x0D] or 1
        self.guid = _guid(head[0xA0:0xB0])
        self.to_go = is_to_go(head)
        if self.to_go:
            self.guid = GUID_WIN7
        if self.guid not in (GUID_WIN7, GUID_EOW):
            # Windows Vista writes no GUID: the volume header is NTFS's with
            # the signature changed and the MFT mirror's cluster number
            # replaced by the first metadata block's (libbde's format notes).
            self.generation = "Vista"
            cluster = self.sector_size * self.sectors_per_cluster
            first = struct.unpack_from("<Q", head, 0x38)[0] * cluster
            offsets = [first]
            try:
                block = self.source.read_at(first, 64)
                if block[:8] == SIGNATURE and \
                        struct.unpack_from("<H", block, 10)[0] == 1:
                    offsets = list(struct.unpack_from("<3Q", block, 32))
                    self.mft_mirror = struct.unpack_from("<Q", block, 56)[0]
            except Exception:
                pass
        else:
            self.generation = ("Windows 7 or later"
                               if self.guid == GUID_WIN7 else
                               "Windows 8 or later, used disk space only"
                               if self.guid == GUID_EOW
                               else "unknown (%s)" % self.guid)
            offsets = struct.unpack_from(
                "<3Q", head, TO_GO_OFFSETS if self.to_go else 0xB0)
            if self.guid == GUID_EOW:
                self._read_eow(struct.unpack_from("<2Q", head, 0xC8))
        self.metadata_offsets = [o for o in offsets if 0 < o < (self.size or 1 << 62)]
        if not self.metadata_offsets:
            self.findings.append(
                "The volume carries a BitLocker signature but no usable "
                "metadata offsets; the header may be damaged.")
        elif self._read_copies():
            return
        else:
            self.findings.append("None of the three metadata copies parsed.")
        # The first sector can be there and still point to the wrong places.
        got = find_metadata(self.source) if self.generation != "Vista" \
            else None
        if got and set(got[0]) != set(self.metadata_offsets):
            self.metadata_offsets = [
                o for o in got[0] if 0 < o < (self.size or 1 << 62)]
            if self._read_copies():
                self.findings.append(_t("bitlocker.metadata_found")
                                     % got[0][0])

    def _read_copies(self):
        """Read the first of the three copies whose checksum is right; when
        none is, the first that can be read, and say so."""
        states = []
        for off in self.metadata_offsets:
            try:
                states.append(_checksum_ok(self.source, off))
            except Exception:
                states.append(False)
        for want in (True, None, False):
            for i, off in enumerate(self.metadata_offsets):
                if states[i] is not want:
                    continue
                self.protectors = []
                try:
                    if not self._read_metadata(off):
                        continue
                except Exception:
                    continue
                if want is False:
                    self.findings.append(_t("bitlocker.metadata_unsound"))
                elif i:
                    self.findings.append(
                        "Metadata copy %d was used; copies before it are "
                        "damaged." % (i + 1))
                self.valid = True
                return True
        self.protectors = []
        return False

    def _read_eow(self, offsets):
        """Encrypt-on-Write ("used disk space only"): Windows encrypts a
        block only once it has been written, and keeps a bitmap per region
        of the volume saying which blocks are encrypted; the rest is still
        plaintext, old deleted data included. Layout from libbde's format
        notes (FVE-EOW descriptor, FVE-EOWBM block maps, FVE-EOWBR
        records; of a block map's records the highest sequence number
        holds)."""
        self.eow = None
        for off in offsets:
            if not 0 < off < (self.size or 1 << 62):
                continue
            d = self.source.read_at(off, 4096)
            if len(d) < 56 or d[:8] != EOW_SIGNATURE:
                continue
            (hdr_size, data_size, _lss, _pss, block, log_size, _entry,
             count) = struct.unpack_from("<HHIIIIII", d, 8)
            if not block or count > (len(d) - 56) // 8:
                continue
            maps = []
            for bm_off in struct.unpack_from("<%dQ" % count, d, 56):
                m = self._read_eow_map(bm_off, block)
                if m is None:
                    break
                maps.append(m)
            else:
                self.eow = {"block": block, "maps": sorted(
                    maps, key=lambda m: m["region"]),
                    "reserved": [(o, data_size) for o in offsets if o] +
                    [(m["offset"], m["size"]) for m in maps] +
                    [(m["log"], log_size) for m in maps if m["log"]]}
                return
        self.findings.append(
            "This volume encrypts used disk space only, but its map of "
            "which blocks are encrypted did not parse; blocks Windows "
            "never wrote will read as noise.")

    def _read_eow_map(self, offset, block):
        d = self.source.read_at(offset, 512)
        if len(d) < 60 or d[:10] != EOW_MAP_SIGNATURE:
            return None
        (size, _index, region, region_size, log, rec1, rec2,
         rec_size) = struct.unpack_from("<IIQQQIII", d, 12)
        if not 0 < size <= 64 << 20:
            return None
        whole = self.source.read_at(offset, size)
        best = None
        for rec in (rec1, rec2):
            r = whole[rec:rec + rec_size] if rec else b""
            if len(r) < 36 or r[:10] != EOW_RECORD_SIGNATURE:
                continue
            bits, seq = struct.unpack_from("<IQ", r, 16)
            bitmap = r[36:36 + (bits + 7) // 8]
            if best is None or seq > best[0]:
                best = (seq, bits, bitmap)
        if best is None:
            return None
        return {"offset": offset, "size": size, "region": region,
                "region_size": region_size, "log": log, "bits": best[1],
                "bitmap": best[2]}

    @staticmethod
    def eow_done(m):
        """Whether all of a block map's region is marked as encrypted."""
        return len(m["bitmap"]) * 8 >= m["bits"] and all(
            m["bitmap"][n >> 3] & 1 << (n & 7) for n in range(m["bits"]))

    def _eow_encrypted(self, offset):
        """Whether the block holding `offset` has been encrypted."""
        maps = self.eow["maps"]
        for m in reversed(maps):
            if m["region"] <= offset:
                bit = (offset - m["region"]) // self.eow["block"]
                if bit >= m["bits"] or bit >= len(m["bitmap"]) * 8:
                    return True
                return bool(m["bitmap"][bit >> 3] & (1 << (bit & 7)))
        return True

    def _read_metadata(self, offset):
        block = self.source.read_at(offset, 512)
        if len(block) < 64 or block[0:8] != SIGNATURE:
            return False
        # The whole of it, up to the 64 KiB a metadata block has: a system
        # drive with a TPM protector fills some 17 KB.
        size = 64 + struct.unpack_from("<I", self.source.read_at(
            offset + 64, 4))[0]
        blob = self.source.read_at(offset, min(max(size, 4096), 0x10000))
        # The block header (libbde's "FVE metadata block header"): the
        # conversion state, and how far encryption has got -- sectors
        # from `encrypted_size` on are still plaintext on a volume part
        # way through being encrypted (or decrypted).
        (self.block_version, self.current_state, self.next_state,
         self.encrypted_size, _convert_size, self.header_sectors) = \
            struct.unpack_from("<HHHQII", block, 10)

        hdr = 64
        (meta_size, meta_version, hdr_size, copy_size) = struct.unpack_from(
            "<4I", blob, hdr)
        if meta_version not in (1, 2) or meta_size < 48 or meta_size > len(blob):
            return False
        self.volume_guid = _guid(blob[hdr + 16:hdr + 32])
        self.next_counter = struct.unpack_from("<I", blob, hdr + 32)[0]
        self.method = struct.unpack_from("<H", blob, hdr + 36)[0]
        self.created = _filetime(struct.unpack_from("<Q", blob, hdr + 40)[0])

        known = ENCRYPTION_METHODS.get(self.method)
        if known:
            self.method_name, self.mode, self.key_bytes = known
        else:
            self.method_name = "Unknown (0x%04X)" % self.method
            self.mode = None
            self.findings.append(
                "Unrecognised encryption method 0x%04X. The volume will not "
                "be decrypted rather than decrypted wrongly." % self.method)

        entries = _entries(blob, hdr + meta_size, hdr + min(meta_size + copy_size,
                                                            len(blob) - hdr))
        entries = _entries(blob, hdr + 48, hdr + min(meta_size, len(blob) - hdr))

        self.description = None
        self._fvek_entry = None
        self._auto_entry = None
        for e in entries:
            if e["entry_type"] == ENTRY_VMK and e["value_type"] == VALUE_VMK:
                self.protectors.append(self._parse_vmk(e["data"]))
            elif e["entry_type"] == ENTRY_FVEK and e["value_type"] == VALUE_AES_CCM:
                self._fvek_entry = e["data"]
            elif e["entry_type"] == ENTRY_AUTO_UNLOCK and \
                    e["value_type"] == VALUE_AES_CCM:
                self._auto_entry = e["data"]
            elif e["entry_type"] == ENTRY_DESCRIPTION:
                self.description = e["data"].decode("utf-16-le", "replace") \
                    .rstrip("\x00")
            elif e["entry_type"] == ENTRY_VOLUME_HEADER and \
                    e["value_type"] == VALUE_OFFSET_SIZE and len(e["data"]) >= 16:
                vo, vs = struct.unpack_from("<QQ", e["data"], 0)
                self.volume_header = {"offset": vo, "size": vs}
        return True

    def _parse_vmk(self, data):
        guid = _guid(data[0:16])
        changed = _filetime(struct.unpack_from("<Q", data, 16)[0])
        ptype = struct.unpack_from("<H", data, 26)[0]
        return Protector(guid, changed, ptype, _entries(data, 28, len(data)))

    def info(self):
        usable = [p for p in self.protectors if p.usable]
        return {
            "type": "bitlocker",
            "valid": self.valid,
            "generation": getattr(self, "generation", None),
            "volume_guid": str(getattr(self, "volume_guid", "")) or None,
            "encryption": self.method_name,
            "mode": self.mode,
            "key_bits": (self.key_bytes or 0) * 8,
            "created": getattr(self, "created", None),
            "description": getattr(self, "description", None),
            "sector_size": getattr(self, "sector_size", 512),
            "protectors": [p.info() for p in self.protectors],
            "recoverable": bool(usable),
            "accepts": sorted({p.kind for p in usable}),
            "findings": self.findings + self._advice(),
        }

    @property
    def unlocked(self):
        return self.fvek is not None or getattr(self, "plain", False)

    def export_key(self):
        return self.fvek

    def restore_key(self, key):
        """Unlock from a key kept by an earlier unlock. The decrypted header
        must still show a filesystem, or the key is dropped again."""
        if not self.valid or self.mode is None or not key:
            return False
        self.fvek = bytes(key)
        self._kc = None
        try:
            ok = self.verify().get("ok", False)
        except Exception:
            ok = False
        if not ok:
            self.fvek = None
            self._kc = None
        return ok

    def unlock(self, secret, kind=None, progress=None, bek_key=None):
        if not self.valid:
            return {"unlocked": False, "reason": _t("bitlocker.usable_bitlocker_metadata")}
        if self.decrypted:
            # Fully decrypted (BitLocker turned off, metadata left behind):
            # nothing is encrypted, so there is no key to find.
            self.plain = True
            check = self.verify()
            return {"unlocked": True, "protector": "none (volume decrypted)",
                    "protector_guid": None, "encryption": "none",
                    "verified": check.get("ok", False),
                    "verified_filesystem": check.get("filesystem"),
                    "reason": None}
        if self.mode is None:
            return {"unlocked": False,
                    "reason": _t("bitlocker.encryption_method_x_x") % self.method}
        secret = (secret or "").strip()
        has_free = any(p.usable and p.kind == "none" for p in self.protectors)
        if not secret and not bek_key and not has_free:
            return {"unlocked": False, "reason": _t("bitlocker.password_key_supplied")}

        looks_recovery = _is_recovery_format(secret) if secret else False
        tried = []
        for p in self.protectors:
            if not p.usable or p.kind == "tpm":
                continue
            if kind and p.kind != kind:
                continue
            if p.kind == "recovery":
                if not secret or not looks_recovery:
                    continue
            elif p.kind == "password":
                if not secret or looks_recovery:
                    continue
            elif p.kind == "keyfile":
                if not bek_key:
                    continue
            tried.append(p.name)
            try:
                vmk = self._unwrap_vmk(p, secret, progress, bek_key=bek_key)
            except ccm.MacMismatch:
                continue
            except Exception as exc:
                self.findings.append("%s: %s" % (p.name, exc))
                continue
            if vmk is None:
                continue
            try:
                fvek = self._unwrap_fvek(vmk)
            except ccm.MacMismatch:
                return {"unlocked": False,
                        "reason": _t("bitlocker.opened_volume_master_key") % p.name}
            self.fvek = fvek
            self._open_auto_unlock_key(vmk)
            check = self.verify()
            return {"unlocked": True, "protector": p.name,
                    "protector_guid": str(p.guid),
                    "encryption": self.method_name,
                    "verified_filesystem": check.get("filesystem"),
                    "verified": check.get("ok", False),
                    "reason": None if check.get("ok") else
                    "The key verified cryptographically but the decrypted "
                    "volume header carries no filesystem signature."}

        if not tried:
            return {"unlocked": False,
                    "reason": _t("bitlocker.nothing_volume_accepts_kind")
                              % ", ".join(p.name for p in self.protectors)}
        return {"unlocked": False,
                "reason": _t("bitlocker.incorrect") % (" or ".join(tried).lower())}

    def _unwrap_vmk(self, protector, secret, progress=None, bek_key=None):
        if protector.kind == "none":
            return self._unwrap_clear_vmk(protector)

        salt = None
        outer, nested = [], []
        for e in protector.entries:
            if e["value_type"] == VALUE_AES_CCM:
                outer.append(e["data"])
            elif e["value_type"] == VALUE_STRETCH_KEY and len(e["data"]) >= 20:
                salt = e["data"][4:20]
                nested += [n["data"] for n in
                           _entries(e["data"], 20, len(e["data"]))
                           if n["value_type"] == VALUE_AES_CCM]
        candidates = outer + nested
        if protector.kind == "keyfile":
            # A startup key (.BEK) wraps the VMK directly: there is no
            # stretch key and no salt, unlike a password or recovery
            # password (libbde, dislocker and Dissect all read it so).
            if not bek_key:
                return None
            for blob in outer:
                try:
                    return _ccm_open(bek_key, blob)
                except (ccm.MacMismatch, Unsupported):
                    continue
            return None
        if salt is None or not candidates:
            return None

        if protector.kind == "recovery":
            digits = _recovery_digits(secret)
            if digits is None:
                return None
            initial = hashlib.sha256(digits).digest()
        else:
            # The double-SHA256 digest BitLocker itself derives from a typed
            # password, before _stretch() does the actual, expensive KDF
            # work. Reproduced exactly for the same reason as _stretch().
            initial = hashlib.sha256(
                hashlib.sha256(secret.encode("utf-16-le")).digest()).digest()

        key = _stretch(initial, salt, progress)
        for blob in candidates:
            try:
                return _ccm_open(key, blob)
            except ccm.MacMismatch:
                continue
            except Unsupported:
                continue
        return None

    @staticmethod
    def _unwrap_clear_vmk(protector):
        """A clear-key protector's own entries hold the unwrapping key
        directly (a Key (0x0001) entry -- a 4-byte encryption-method field
        then the raw key) alongside the AES-CCM-wrapped VMK; unlike every
        other protector kind, there's no stretch key or salt at all."""
        raw_key = None
        candidates = []
        for e in protector.entries:
            if e["value_type"] == VALUE_KEY and len(e["data"]) > 4:
                raw_key = e["data"][4:]
            elif e["value_type"] == VALUE_AES_CCM:
                candidates.append(e["data"])
        if raw_key is None or not candidates:
            return None
        for blob in candidates:
            try:
                return _ccm_open(raw_key, blob)
            except ccm.MacMismatch:
                continue
            except Unsupported:
                continue
        return None

    def _open_auto_unlock_key(self, vmk):
        if not getattr(self, "_auto_entry", None):
            return
        try:
            self.auto_unlock_key = _ccm_open(vmk, self._auto_entry)
        except Exception as exc:
            self.findings.append(
                "The key this drive keeps for unlocking data drives did not "
                "open: %s" % (exc or type(exc).__name__))

    def auto_unlock_match(self, entries):
        """Those of a system drive's auto_unlock_entries that are for this
        volume, by the GUID of the protector they belong to."""
        mine = {p.guid for p in self.protectors if p.kind == "keyfile"}
        return [e for e in entries if e["protector"] in mine]

    @staticmethod
    def open_auto_unlock_entry(entry, system):
        """The raw external key in one of auto_unlock_entries, given the
        unlocked system volume whose registry it came from; None if it does
        not open."""
        if not system.auto_unlock_key:
            return None
        try:
            return _ccm_open(system.auto_unlock_key, entry["wrapped"])
        except (ccm.MacMismatch, Unsupported):
            return None

    def _unwrap_fvek(self, vmk):
        if not self._fvek_entry:
            raise Unsupported(_t("bitlocker.encryption_key_entry_metadata"))
        return _ccm_open(vmk, self._fvek_entry)

    def _keys(self):
        n = self.key_bytes
        if self.mode == "xts":
            return aes.AES(self.fvek[:n]), aes.AES(self.fvek[n:n * 2])
        if self.mode == "cbc-diffuser":
            # Unlike XTS, the two components are NOT packed tightly: each
            # sits in its own fixed 256-bit (32-byte) slot regardless of the
            # actual AES key size, so AES-128-diffuser leaves 16 unused
            # bytes at the end of each slot. Verified against dislocker's
            # dis_crypt_set_fvekey() (src/encryption/encommon.c), which
            # reads the tweak key from a hardcoded fvekey+0x20 for both
            # AES-128-diffuser and AES-256-diffuser -- matching the
            # whitepaper's "both components are provided with 256 bits of
            # key material... some of the key bits may go unused" (4.1).
            return aes.AES(self.fvek[:n]), aes.AES(self.fvek[0x20:0x20 + n])
        return aes.AES(self.fvek[:n]), None

    def decrypt_sector(self, offset, data):
        k1, k2 = self._cached_keys()
        if self.mode == "xts":
            return aes.xts_decrypt(k1, k2, offset // self.sector_size, data,
                                   sector_size=self.sector_size)
        iv = k1.encrypt_block(struct.pack("<Q", offset) + b"\x00" * 8)
        plain = aes.cbc_decrypt(k1, iv, data)
        if self.mode == "cbc-diffuser":
            plain = diffuser_decrypt(plain, k2, offset, self.sector_size)
        return plain

    def _cached_keys(self):
        if getattr(self, "_kc", None) is None:
            self._kc = self._keys()
        return self._kc

    def verify(self):
        if not self.fvek and not getattr(self, "plain", False):
            return {"ok": False, "filesystem": None}
        head = self.read(0, 512)
        name = None
        if head[3:11] == b"NTFS    ":
            name = "NTFS"
        elif head[3:11] == b"EXFAT   ":
            name = "exFAT"
        elif head[54:62] in (b"FAT12   ", b"FAT16   "):
            name = head[54:62].decode().strip()
        elif head[82:90] == b"FAT32   ":
            name = "FAT32"
        ok = bool(name) and head[510:512] == b"\x55\xAA"
        return {"ok": ok, "filesystem": name}

    DECRYPTED = 1
    ENCRYPTED = 4

    @property
    def decrypted(self):
        return getattr(self, "current_state", None) == self.DECRYPTED

    def _reserved(self):
        """Byte ranges of the volume that read as zeroes once it is
        unlocked: the three metadata blocks, and the place the first
        sectors of the volume were moved to (they are read at sector 0
        instead). This is how Windows presents them, and how libbde,
        dislocker and Dissect read them; decrypting them gives noise."""
        got = getattr(self, "_reserved_cache", None)
        if got is not None:
            return got
        ss = self.sector_size
        if getattr(self, "block_version", 2) >= 2:
            block = (0x10000 + ss - 1) // ss * ss
        else:
            cluster = ss * (getattr(self, "sectors_per_cluster", 1) or 1)
            block = (cluster + 0x3FFF) & ~(cluster - 1)
        ranges = [(o, block) for o in self.metadata_offsets]
        eow = getattr(self, "eow", None)
        if eow:
            ranges += [(o, (n + ss - 1) // ss * ss)
                       for o, n in eow["reserved"]]
        vh = self.volume_header or {}
        if vh.get("size"):
            ranges.append((vh["offset"], vh["size"]))
        self._reserved_cache = sorted(ranges)
        return self._reserved_cache

    @property
    def plaintext_size(self):
        return self.size

    def read(self, offset, length):
        plain_volume = getattr(self, "plain", False)
        if not self.fvek and not plain_volume:
            raise Unsupported(_t("bitlocker.volume_locked"))
        ss = self.sector_size
        out = bytearray()
        start = offset - (offset % ss)
        end = offset + length
        pos = start
        vh = self.volume_header or {}
        vh_off, vh_size = vh.get("offset", 0), vh.get("size", 0)
        reserved = self._reserved()
        eow = getattr(self, "eow", None)
        # Before Encrypt-on-Write, a volume part way through conversion is
        # encrypted up to `encrypted_size` and plaintext after it; with it,
        # the block map says, and `encrypted_size` is just the volume size.
        tail = 0 if eow else (getattr(self, "encrypted_size", 0) or 0)
        vista = self.generation == "Vista"
        while pos < end:
            if vista and pos < 0x2000:
                # Vista leaves its first 16 sectors unencrypted; the first
                # is shown as the NTFS boot sector it replaced.
                raw = bytearray(self.source.read_at(pos, ss))
                if len(raw) < ss:
                    break
                if pos == 0:
                    raw[3:11] = b"NTFS    "
                    raw[0x38:0x40] = struct.pack(
                        "<Q", getattr(self, "mft_mirror", 0))
                out += raw
                pos += ss
                continue
            if vh_size and pos < vh_size:
                src_off = vh_off + pos
            elif any(o <= pos < o + n for o, n in reserved):
                if pos >= self.size:
                    break
                out += bytes(ss)
                pos += ss
                continue
            else:
                src_off = pos
            raw = self.source.read_at(src_off, ss)
            if len(raw) < ss:
                break
            if plain_volume or (tail and src_off >= tail) or (
                    eow and not self._eow_encrypted(src_off)):
                out += raw
            else:
                out += self.decrypt_sector(src_off, raw)
            pos += ss
        head = offset - start
        return bytes(out[head:head + length])

    def _advice(self):
        if not self.protectors:
            return ["No key protectors were found in the metadata."]
        if any(p.kind == "none" for p in self.protectors):
            return ["A clear-key protector is present: this volume can be "
                    "opened with no secret at all. That normally means "
                    "encryption was suspended or still in progress."]
        if not any(p.usable for p in self.protectors):
            kinds = ", ".join(sorted({p.name for p in self.protectors}))
            return ["Every protector on this volume (%s) is bound to hardware "
                    "that did not come with the image. No password or recovery "
                    "key will open it." % kinds]
        return []
