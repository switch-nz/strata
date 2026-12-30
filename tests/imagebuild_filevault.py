#!/usr/bin/env python3
"""Build small FileVault volumes for the unit tests and the cross-check.

* build_corestorage(): a Core Storage physical volume (FileVault 2 as Mac
  OS X 10.7 to macOS 10.12 write it) holding one encrypted logical volume
  with an HFS+ filesystem, a passphrase user and a recovery user. With
  wiped=True the encryption context is left out of the metadata and
  returned separately as an EncryptedRoot.plist.wipekey, as on a system
  volume.
* build_apfs_encrypted(): the synthetic APFS container of imagebuild_apfs
  with its volume encrypted: container and volume key bags, a 256-bit (or,
  with cs_compatible=True, a 128-bit Core Storage compatible) volume key,
  encrypted catalog node and file extents with crypto IDs that differ from
  their block numbers, and a file several blocks long.

Both follow the same layouts Strata reads (engine/filevault.py,
engine/fs/apfskeys.py). Built here they say nothing on their own about the
real formats: tests/crosscheck_more.py opens them with libfvde and
libfsapfs as well, which is what makes them evidence.
"""

import hashlib
import os
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.crypto import aes as aes_mod                       # noqa: E402
from engine import filevault                                   # noqa: E402

import imagebuild_apfs as apfs_build                           # noqa: E402
import imagebuild_hfsplus as hfs_build                         # noqa: E402

SECTOR = 512
PASSWORD = "fv-test-pass"
RECOVERY = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX"


# --- primitives ---------------------------------------------------------------

def xts_encrypt(k1, k2, tweak, data):
    """AES-XTS encryption of one unit (length a multiple of 16)."""
    c1 = aes_mod.AES(bytes(k1))
    c2 = aes_mod.AES(bytes(k2))
    t = c2.encrypt_block(struct.pack("<Q", tweak) + b"\x00" * 8)
    out = bytearray()
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += bytes(x ^ y for x, y in zip(
            c1.encrypt_block(bytes(x ^ y for x, y in zip(blk, t))), t))
        t = aes_mod._gf_mul_alpha(t)
    return bytes(out)


def xts_sectors(k1, k2, first, data):
    return b"".join(xts_encrypt(k1, k2, first + i // SECTOR,
                                data[i:i + SECTOR])
                    for i in range(0, len(data), SECTOR))


def aes_wrap(kek, key):
    """RFC 3394 key wrap with the default integrity value."""
    c = aes_mod.AES(bytes(kek))
    n = len(key) // 8
    a = b"\xa6" * 8
    r = [key[8 * i:8 * i + 8] for i in range(n)]
    for j in range(6):
        for i in range(n):
            b = c.encrypt_block(a + r[i])
            t = n * j + i + 1
            a = (struct.unpack(">Q", b[:8])[0] ^ t).to_bytes(8, "big")
            r[i] = b[8:]
    return a + b"".join(r)


def crc32c_weak(data, seed=0xFFFFFFFF):
    return filevault._crc32c_weak(data, seed)


def _det(label, n=16):
    """Deterministic test bytes."""
    return hashlib.sha256(label.encode()).digest()[:n]


# --- Core Storage -------------------------------------------------------------

BLOCK = 4096
META = 8192
CS_KEY_DATA = _det("cs key data")
CS_PV_UUID = _det("cs pv uuid")
CS_VG_UUID = _det("cs vg uuid")
CS_LV_UUID = _det("cs lv uuid")
CS_LVF_UUID = _det("cs lvf uuid")
CS_FAMILY_UUID = _det("cs family uuid")
CS_VMK = _det("cs volume master key")
CS_KEK = _det("cs key encrypting key")
CS_USER_UUID = _det("cs user")
CS_RECOVERY_UUID = _det("cs recovery user")
CS_KEK_IDENT = _det("cs kek ident")
CS_ITERATIONS = 1000
LV_NAME = "Strata FV"

HFS_FILES = [
    ("hello.txt", b"Hello from inside FileVault.\n"),
    ("big.bin", bytes((i * 7 + 3) & 0xFF for i in range(50000))),
]


def _u(b):
    return str(uuid.UUID(bytes=b)).upper()


def _plist_value(v):
    if isinstance(v, bool):
        return "<true/>" if v else "<false/>"
    if isinstance(v, int):
        return '<integer size="64">0x%x</integer>' % v
    if isinstance(v, bytes):
        import base64
        return "<data>%s</data>" % base64.b64encode(v).decode()
    if isinstance(v, dict):
        return "<dict>%s</dict>" % "".join(
            "<key>%s</key>%s" % (k, _plist_value(x)) for k, x in v.items())
    if isinstance(v, list):
        return "<array>%s</array>" % "".join(_plist_value(x) for x in v)
    return "<string>%s</string>" % v


def plist(d):
    return _plist_value(d).encode()


def _passphrase_struct(passphrase, salt):
    pk = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt,
                             CS_ITERATIONS, 16)
    s = bytearray(284)
    struct.pack_into("<II", s, 0, 3, 16)
    s[8:24] = salt
    struct.pack_into("<II", s, 24, 0x10, 24)
    s[32:56] = aes_wrap(pk, CS_KEK)
    struct.pack_into("<I", s, 168, CS_ITERATIONS)
    return bytes(s)


def _kek_wrapped_vmk():
    s = bytearray(256)
    struct.pack_into("<II", s, 0, 2, 24)
    s[8:32] = aes_wrap(CS_KEK, CS_VMK)
    return bytes(s)


def cs_context():
    return {
        "ConversionInfo": {"ConversionStatus": "Complete",
                           "TargetContext": 1},
        "CryptoUsers": [
            {"PassphraseWrappedKEKStruct":
                _passphrase_struct(PASSWORD, _det("salt user")),
             "KeyEncryptingKeyIdent": _u(CS_KEK_IDENT),
             "UserIdent": _u(CS_USER_UUID), "UserType": 0x10000001,
             "UserFullName": "Test User", "PassphraseHint": "the usual",
             "WrapVersion": 1},
            {"PassphraseWrappedKEKStruct":
                _passphrase_struct(RECOVERY, _det("salt recovery")),
             "KeyEncryptingKeyIdent": _u(CS_KEK_IDENT),
             "UserIdent": _u(CS_RECOVERY_UUID), "UserType": 0x10060002,
             "WrapVersion": 1},
        ],
        "LastUpdateTime": 1700000000,
        "WrappedVolumeKeys": [
            {"BlockAlgorithm": "None", "KEKWrappedVolumeKeyStruct": b"",
             "KeyEncryptingKeyIdent": "none", "VolumeKeyIndex": 0,
             "WrapVersion": 1},
            {"BlockAlgorithm": "AES-XTS",
             "KEKWrappedVolumeKeyStruct": _kek_wrapped_vmk(),
             "KeyEncryptingKeyIdent": _u(CS_KEK_IDENT),
             "VolumeKeyIdent": _u(_det("cs volume key ident")),
             "VolumeKeyIndex": 1, "WrapVersion": 1},
        ],
    }


def _block(btype, oid, txid, body, number):
    b = bytearray(META)
    struct.pack_into("<IIHHI", b, 0, 0, 0xFFFFFFFF, 1, btype, 1)
    struct.pack_into("<QQQ", b, 16, txid, oid, number)
    struct.pack_into("<I", b, 48, META)
    b[64:64 + len(body)] = body
    struct.pack_into("<I", b, 0, crc32c_weak(bytes(b[8:])))
    return bytes(b)


def build_hfs():
    return hfs_build.build([hfs_build.File(n, d) for n, d in HFS_FILES],
                           name="FVTEST")


def build_corestorage(wiped=False, lv_size=None, payload=None,
                      gap_blocks=0):
    """(image bytes, wipekey bytes or None, plaintext of the logical
    volume). `gap_blocks` splits the logical volume into two segments with
    unrelated physical blocks between them."""
    payload = payload if payload is not None else build_hfs()
    lv_blocks = (len(payload) + BLOCK - 1) // BLOCK
    lv_size = lv_size or lv_blocks * BLOCK
    payload = payload.ljust(lv_size, b"\x00")

    meta_blocks = [1, 3, 5, 7]                 # 4 copies, 2 blocks each
    enc_meta_block = 16
    enc_meta_count = 8                         # 8 x 4096 = 4 x 8192
    data_block = 32
    pv_blocks = data_block + lv_blocks + gap_blocks + 4
    img = bytearray(pv_blocks * BLOCK)

    # physical volume header
    h = bytearray(512)
    struct.pack_into("<IIHHI", h, 0, 0, 0xFFFFFFFF, 1, 0x10, 1)
    struct.pack_into("<Q", h, 16, 1)
    struct.pack_into("<I", h, 48, SECTOR)
    struct.pack_into("<Q", h, 64, len(img))
    h[88:90] = b"CS"
    struct.pack_into("<IH", h, 90, 1, 4)
    struct.pack_into("<II", h, 96, BLOCK, META)
    struct.pack_into("<4Q", h, 104, *meta_blocks)
    struct.pack_into("<II", h, 168, 16, 2)
    h[176:192] = CS_KEY_DATA
    h[304:320] = CS_PV_UUID
    h[320:336] = CS_VG_UUID
    struct.pack_into("<I", h, 0, crc32c_weak(bytes(h[8:])))
    img[0:512] = h

    # plain metadata (type 0x0011), four identical copies
    vg_plist = plist({
        "com.apple.corestorage.label.sequence": 1,
        "com.apple.corestorage.lvg.uuid": _u(CS_VG_UUID),
        "com.apple.corestorage.lvg.name": "Strata VG",
        "com.apple.corestorage.pv.uuid": _u(CS_PV_UUID),
        "com.apple.corestorage.lvg.physicalVolumes": [_u(CS_PV_UUID)],
    }) + b"\x00"
    body = bytearray(META - 64)
    struct.pack_into("<II", body, 0, META, 3)
    vgd = 512                                   # from the block start
    struct.pack_into("<III", body, 156, vgd, vgd + 48, len(vg_plist))
    struct.pack_into("<Q", body, vgd - 64 + 8, enc_meta_count)
    struct.pack_into("<QQ", body, vgd - 64 + 32, enc_meta_block,
                     enc_meta_block)
    body[vgd - 64 + 48:vgd - 64 + 48 + len(vg_plist)] = vg_plist
    md = _block(0x11, 1, 5, bytes(body), 0)
    for b in meta_blocks:
        img[b * BLOCK:b * BLOCK + META] = md

    # encrypted metadata
    lv_oid, o305 = 10, 11
    lvf = {
        "com.apple.corestorage.lvf.groupUUID": _u(CS_VG_UUID),
        "com.apple.corestorage.lvf.sequence": 2,
        "com.apple.corestorage.lvf.uuid": _u(CS_LVF_UUID),
    }
    if not wiped:
        lvf[filevault.CONTEXT] = cs_context()
    lvf_xml = plist(lvf) + b"\x00"
    b19 = bytearray(META - 64)
    struct.pack_into("<IIII", b19, 40, len(lvf_xml), len(lvf_xml),
                     64 + 80, len(lvf_xml))
    b19[80:80 + len(lvf_xml)] = lvf_xml

    lv_xml = plist({
        filevault.LV_FAMILY: _u(CS_FAMILY_UUID),
        "com.apple.corestorage.lv.groupUUID": _u(CS_VG_UUID),
        "com.apple.corestorage.lv.sequence": 3,
        "com.apple.corestorage.lv.version": 0x10000,
        filevault.LV_HINT: "Apple_HFS",
        filevault.LV_NAME: LV_NAME,
        filevault.LV_SIZE: lv_size,
        filevault.LV_UUID: _u(CS_LV_UUID),
    }) + b"\x00"
    b1a = bytearray(META - 64)
    struct.pack_into("<QQ", b1a, 0, lv_oid, o305)
    struct.pack_into("<IIII", b1a, 56, len(lv_xml), len(lv_xml),
                     64 + 72, len(lv_xml))
    b1a[72:72 + len(lv_xml)] = lv_xml

    if gap_blocks:
        first = lv_blocks // 2
        segs = [(0, first, data_block),
                (first, lv_blocks - first, data_block + first + gap_blocks)]
    else:
        segs = [(0, lv_blocks, data_block)]
    b305 = bytearray(META - 64)
    struct.pack_into("<I", b305, 0, len(segs))
    for i, (lb, n, pb) in enumerate(segs):
        struct.pack_into("<QQI", b305, 8 + 40 * i, 0, lb, n)
        struct.pack_into("<Q", b305, 8 + 40 * i + 32, pb)

    b105 = bytearray(META - 64)
    struct.pack_into("<II", b105, 0, 1, 0)
    struct.pack_into("<QQ", b105, 8, lv_oid, 0)

    if wiped:
        # A system volume's encryption context block is wiped: "LVFwiped"
        # where the checksum would be, the header kept, no data.
        b19_block = bytearray(_block(0x0019, 12, 6, b"", 1))
        b19_block[0:8] = b"LVFwiped"
        struct.pack_into("<I", b19_block, 52, 6)
        b19_block = bytes(b19_block)
    else:
        b19_block = _block(0x0019, 12, 6, bytes(b19), 1)
    blocks = [_block(0x0105, 9, 6, bytes(b105), 0),
              b19_block,
              _block(0x001A, lv_oid, 6, bytes(b1a), 2),
              _block(0x0305, o305, 6, bytes(b305), 3)]
    at = enc_meta_block * BLOCK
    for i, blk in enumerate(blocks):
        img[at + i * META:at + (i + 1) * META] = xts_encrypt(
            CS_KEY_DATA, CS_PV_UUID, i, blk)

    # logical volume data
    tweak = hashlib.sha256(CS_VMK + CS_FAMILY_UUID).digest()[:16]
    for lb, n, pb in segs:
        plain = payload[lb * BLOCK:(lb + n) * BLOCK]
        img[pb * BLOCK:(pb + n) * BLOCK] = xts_sectors(
            CS_VMK, tweak, lb * BLOCK // SECTOR, plain)
    if gap_blocks:
        g = (data_block + segs[0][1]) * BLOCK
        img[g:g + gap_blocks * BLOCK] = b"\x5a" * (gap_blocks * BLOCK)

    wipekey = None
    if wiped:
        doc = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
               b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
               b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
               b'<plist version="1.0">' + plist(cs_context()) +
               b"</plist>\n")
        doc += b"\n" * (-len(doc) % 16)
        wipekey = xts_encrypt(CS_KEY_DATA, bytes(16), 0, doc)
    return bytes(img), wipekey, payload[:lv_size]


# --- encrypted APFS -----------------------------------------------------------

APFS_VEK = _det("apfs vek", 32)
APFS_KEK = _det("apfs kek", 32)
APFS_USER = _det("apfs user")
APFS_ITER = 1000
BIG_FILE = bytes((i * 13 + 5) & 0xFF for i in range(3 * 4096 + 777))
CRYPTO_ID_OFFSET = 1000       # crypto_id = block + this, to tell them apart


def _der(tag, value):
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + value


def _key_blob(ident, flags, wrapped, iterations=None, salt=None, chip=b""):
    inner = _der(0x80, b"\x00") + _der(0x81, ident) + \
        _der(0x82, struct.pack("<IH", 0x49, 2) + chip if chip else
             struct.pack("<IHH", flags, 1, 0)) + \
        _der(0x83, wrapped.ljust(40, b"\x00"))     # 40 bytes, always
    if iterations is not None:
        inner += _der(0x84, iterations.to_bytes(4, "big")) + \
            _der(0x85, salt)
    seq = _der(0x80, b"\x00") + _der(0x81, bytes(32)) + \
        _der(0x82, bytes(8)) + _der(0xA3, inner)
    return _der(0x30, seq)


def _keybag(kind, entries, oid, xid):
    b = bytearray(apfs_build.BLOCK_SIZE)
    struct.pack_into("<QQII", b, 8, oid, xid, 0, 0)
    b[24:28] = kind
    at = 48
    for ident, tag, data in entries:
        struct.pack_into("<16sHH", b, at, ident, tag, len(data))
        b[at + 24:at + 24 + len(data)] = data
        at += (24 + len(data) + 15) & ~15
    struct.pack_into("<HHI", b, 32, 2, len(entries), at - 32)
    return apfs_build.seal(bytes(b))


def _typed(block, otype, subtype, **fields):
    """Set an object's type and subtype (and any other little-endian
    fields given as offset=(fmt, value)) and checksum it again. libfsapfs
    checks object types that Strata's own synthetic images leave at 0."""
    b = bytearray(block)
    struct.pack_into("<II", b, 24, otype, subtype)
    for at, (fmt, value) in fields.items():
        struct.pack_into(fmt, b, int(at[1:]), value)
    return apfs_build.seal(bytes(b))


def _footer(node, flags, key_size, val_size, longest_key, longest_val,
            count):
    """The btree_info_t at the end of a root node."""
    b = bytearray(node)
    struct.pack_into("<IIIIIIQQ", b, len(b) - 40, flags, len(b), key_size,
                     val_size, longest_key, longest_val, count, 1)
    return bytes(b)


def _omap_root(oid, xid, entries):
    """A root-and-leaf object map node with fixed 16-byte keys and values,
    value i ending (i + 1) * 16 bytes before the footer, as Apple lays it
    out. entries: (oid, xid, flags, paddr)."""
    bs = apfs_build.BLOCK_SIZE
    n = len(entries)
    b = bytearray(bs)
    struct.pack_into("<QQII", b, 8, oid, xid, 0x40000002, 0xB)
    struct.pack_into("<HHI", b, 32, 0x7, 0, n)
    struct.pack_into("<HHHH", b, 40, 0, n * 4, n * 4 + n * 16, 0)
    toc, keys = 56, 56 + n * 4
    val_end = bs - 40
    for i, (koid, kxid, flags, paddr) in enumerate(entries):
        struct.pack_into("<HH", b, toc + 4 * i, 16 * i, 16 * (i + 1))
        struct.pack_into("<QQ", b, keys + 16 * i, koid, kxid)
        struct.pack_into("<IIQ", b, val_end - 16 * (i + 1), flags, bs, paddr)
    return apfs_build.seal(_footer(b, 0x7, 16, 16, 16, 16, n))


def _inode(oid, parent, size, name, is_dir=False, crypto_id=0):
    """j_inode_val_t (92 bytes) and its extended fields: the name
    (INO_EXT_TYPE_NAME) and, for a file, the 40-byte j_dstream_t
    (INO_EXT_TYPE_DSTREAM)."""
    B = apfs_build
    head = struct.pack("<QQ", parent, oid)           # parent, private_id
    head += struct.pack("<QQQQ", *([B.SNAP_TIME_NS] * 4))
    head += struct.pack("<Q", 0)
    head += struct.pack("<i", 2 if is_dir else 1)
    head += struct.pack("<II", 0, 0)
    head += struct.pack("<III", 0, 99, 99)
    head += struct.pack("<HHQ", 0o40755 if is_dir else 0o100644, 0, 0)
    fields = [(4, 0x2, name.encode() + b"\x00")]
    if not is_dir:
        bs = B.BLOCK_SIZE
        fields.append((8, 0x20, struct.pack(
            "<QQQQQ", size, (size + bs - 1) // bs * bs, crypto_id, 0, 0)))
    entries = b"".join(struct.pack("<BBH", t, f, len(d))
                       for t, f, d in fields)
    data = b"".join(d + b"\x00" * (-len(d) % 8) for _t, _f, d in fields)
    return head + struct.pack("<HH", len(fields), len(entries) + len(data)) \
        + entries + data


def build_apfs_encrypted(cs_compatible=False, password=PASSWORD, chip=b""):
    """(image bytes, {name: plaintext}) for an encrypted APFS container.
    With `chip`, the 16 bytes that name a Mac's security chip, the password
    alone does not give the key, and the record of it says so, as a public
    macOS 13 disk has it."""
    B = apfs_build
    bs = B.BLOCK_SIZE
    blk_cbag, blk_vbag, blk_xp = B.NEXT_FREE, B.NEXT_FREE + 1, \
        B.NEXT_FREE + 2
    blk_big = blk_xp + 2
    big_blocks = (len(BIG_FILE) + bs - 1) // bs
    total = blk_big + big_blocks

    if cs_compatible:
        vek = APFS_VEK[:16]
        k1 = vek
        k2 = hashlib.sha256(vek + B.UUID).digest()[:16]
        vflags, kflags, kek = 2, 2, APFS_KEK[:16]
    else:
        vek = APFS_VEK
        k1, k2 = vek[:16], vek[16:]
        vflags, kflags, kek = 0, 0, APFS_KEK

    # catalog: the live file gets a crypto id, plus big.bin (inode 4)
    live = [
        (struct.pack("<Q", (B.TYPE_INODE << 60) | 2),
         _inode(2, 1, 0, "root", is_dir=True)),
        (struct.pack("<Q", (B.TYPE_INODE << 60) | 3),
         _inode(3, 2, len(B.LIVE_TXT), "live.txt")),
        (struct.pack("<Q", (B.TYPE_INODE << 60) | 4),
         _inode(4, 2, len(BIG_FILE), "big.bin")),
        (B.drec_key("big.bin"), B.drec_value(4)),
        (B.drec_key("live.txt"), B.drec_value(3)),
        (struct.pack("<QQ", (B.TYPE_FILE_EXTENT << 60) | 3, 0),
         struct.pack("<QQQ", len(B.LIVE_TXT), B.BLK_LIVE_FILE,
                     B.BLK_LIVE_FILE + CRYPTO_ID_OFFSET)),
        (struct.pack("<QQ", (B.TYPE_FILE_EXTENT << 60) | 4, 0),
         struct.pack("<QQQ", big_blocks * bs, blk_big,
                     blk_big + CRYPTO_ID_OFFSET)),
    ]
    out = bytearray(total * bs)

    def put(blk, data):
        out[blk * bs:(blk + 1) * bs] = data

    nx = bytearray(B.nxsb(omap_oid=B.BLK_CONT_OMAP))
    struct.pack_into("<Q", nx, 40, total)
    struct.pack_into("<QQ", nx, 1296, blk_cbag, 1)
    # checkpoint descriptor area: an (empty) checkpoint map and a copy of
    # the superblock, which libfsapfs requires
    struct.pack_into("<I", nx, 104, 2)
    struct.pack_into("<Q", nx, 112, blk_xp)
    struct.pack_into("<II", nx, 136, 0, 2)
    struct.pack_into("<QQ", nx, 8, 1, B.LIVE_XID)     # oid, xid
    put(B.BLK_NX, _typed(nx, 0x80000001, 0))
    cpm = bytearray(bs)
    struct.pack_into("<QQ", cpm, 8, 0x600, B.LIVE_XID)
    struct.pack_into("<II", cpm, 32, 1, 0)
    put(blk_xp, _typed(cpm, 0x4000000C, 0))
    put(blk_xp + 1, _typed(nx, 0x80000001, 0))
    put(B.BLK_CONT_OMAP_TREE, _omap_root(
        0x101, B.LIVE_XID, [(B.VOL_OID, B.LIVE_XID, 0, B.BLK_VOL)]))
    put(B.BLK_CONT_OMAP, _typed(B.omap_superblock(
        0x100, B.LIVE_XID, B.BLK_CONT_OMAP_TREE), 0x4000000B, 0))
    apsb = bytearray(B.apsb(B.VOL_OID, B.LIVE_XID, B.BLK_VOL_OMAP,
                            B.CATALOG_OID, 0))
    struct.pack_into("<Q", apsb, 264, 0x8)      # ONEKEY, not UNENCRYPTED
    struct.pack_into("<QQ", apsb, 8, B.VOL_OID, B.LIVE_XID)
    put(B.BLK_VOL, _typed(apsb, 0xD, 0))
    # volume omap: the catalog is flagged encrypted (OMAP_VAL_ENCRYPTED)
    put(B.BLK_VOL_OMAP_TREE, _omap_root(
        0x102, B.LIVE_XID, [(B.CATALOG_OID, B.LIVE_XID, 0x4,
                             B.BLK_CATALOG)]))
    put(B.BLK_VOL_OMAP, _typed(B.omap_superblock(
        0x102, B.LIVE_XID, B.BLK_VOL_OMAP_TREE), 0x4000000B, 0))
    live.sort(key=lambda kv: (struct.unpack_from("<Q", kv[0])[0]
                              & 0x0FFFFFFFFFFFFFFF,
                              struct.unpack_from("<Q", kv[0])[0] >> 60,
                              kv[0][8:]))
    cat = _typed(_footer(B.btree_leaf(B.CATALOG_OID, B.LIVE_XID,
                                      B.OBJ_FSTREE, live, root=True),
                         0, 0, 0, 64, 128, len(live)), 0x2, 0xE)
    put(B.BLK_CATALOG, xts_sectors(k1, k2, B.BLK_CATALOG * bs // SECTOR,
                                   cat))
    put(B.BLK_LIVE_FILE, xts_sectors(
        k1, k2, (B.BLK_LIVE_FILE + CRYPTO_ID_OFFSET) * bs // SECTOR,
        B.LIVE_TXT.ljust(bs, b"\x00")))
    padded = BIG_FILE.ljust(big_blocks * bs, b"\x00")
    for i in range(big_blocks):
        put(blk_big + i, xts_sectors(
            k1, k2, (blk_big + CRYPTO_ID_OFFSET + i) * bs // SECTOR,
            padded[i * bs:(i + 1) * bs]))

    # key bags
    salt = _det("apfs salt")
    pk = hashlib.pbkdf2_hmac("sha256", password.encode() + chip, salt,
                             APFS_ITER,
                             16 if kflags & 2 else 32)
    kek_blob = _key_blob(APFS_USER, kflags, aes_wrap(pk, kek),
                         APFS_ITER, salt, chip)
    vek_blob = _key_blob(B.UUID, vflags, aes_wrap(kek, vek))
    vbag = _keybag(b"scer", [(APFS_USER, 3, kek_blob),
                             (APFS_USER, 4, b"the usual")], 0x500, 1)
    put(blk_vbag, xts_sectors(B.UUID, B.UUID, blk_vbag * bs // SECTOR,
                              vbag))
    cbag = _keybag(b"syek", [
        (B.UUID, 2, vek_blob),
        (B.UUID, 3, struct.pack("<QQ", blk_vbag, 1))], 0x501, 1)
    put(blk_cbag, xts_sectors(B.UUID, B.UUID, blk_cbag * bs // SECTOR,
                              cbag))
    return bytes(out), {"live.txt": B.LIVE_TXT, "big.bin": BIG_FILE}


if __name__ == "__main__":
    # Write the volumes out for the cross-check:
    #   imagebuild_filevault.py OUTDIR
    outdir = sys.argv[1] if len(sys.argv) > 1 else "."
    img, _wk, _plain = build_corestorage(gap_blocks=3)
    with open(os.path.join(outdir, "strata-corestorage.raw"), "wb") as fh:
        fh.write(img)
    img, wk, _plain = build_corestorage(wiped=True)
    with open(os.path.join(outdir, "strata-corestorage-wiped.raw"),
              "wb") as fh:
        fh.write(img)
    with open(os.path.join(outdir, "EncryptedRoot.plist.wipekey"),
              "wb") as fh:
        fh.write(wk)
    for cs, name in ((False, "strata-apfs-encrypted.raw"),
                     (True, "strata-apfs-encrypted-cs.raw")):
        img, _files = build_apfs_encrypted(cs_compatible=cs)
        with open(os.path.join(outdir, name), "wb") as fh:
            fh.write(img)
