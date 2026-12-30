from .streams import UnsupportedStream
from .ranges import known, read_runs
from .damage import Damage, no_record, short_read
from . import apfsgone, apfskeys
from .. import decmpfs
from ..ewf import OffsetReader
from .. import native
from .. import xattr as xattr_mod
from ..text import t as _t
from ..crypto import aes
import datetime
import hashlib
import struct

NX_MAGIC = b"NXSB"
APFS_MAGIC = b"APSB"

OBJECT_TYPE_MASK = 0x0000FFFF
OBJ_BTREE = 0x0002             # the first block of a tree
OBJ_BTREE_NODE = 0x0003        # one below it

BTNODE_ROOT = 0x0001
BTNODE_LEAF = 0x0002
BTNODE_FIXED_KV_SIZE = 0x0004
BTNODE_HASHED = 0x0008

OMAP_VAL_DELETED = 0x1
INCOMPAT_SEALED = 0x20
OBJ_PHYSICAL = 0x40000000
# How the blocks of a sealed volume's catalog are hashed (apfs_hash_type_t).
SEAL_HASHES = {1: "sha256", 2: "sha512_256", 3: "sha384", 4: "sha512"}

TYPE_SNAP_METADATA = 1
TYPE_INODE = 3
TYPE_XATTR = 4
TYPE_DSTREAM_ID = 6
TYPE_FILE_EXTENT = 8
TYPE_DIR_REC = 9
TYPE_SNAP_NAME = 11
SNAP_META_DATALESS = 0x1
SNAP_META_MERGE_IN_PROGRESS = 0x2

ROOT_DIR_OID = 2
UF_COMPRESSED = 0x20
DECMPFS_XATTR = "com.apple.decmpfs"
RESOURCE_FORK_XATTR = "com.apple.ResourceFork"

def fletcher64(data):
    """The APFS object checksum of a block (its first 8 bytes, the stored
    checksum, skipped). Native when the sidecar is loaded; `_fletcher64_py`
    is the reference."""
    if native.available():
        try:
            return native.fletcher64(data)
        except native.NativeError:
            pass
    return _fletcher64_py(data)

def _fletcher64_py(data):
    body = data[8:]
    if len(body) % 4:
        body = body + b"\x00" * (4 - len(body) % 4)
    s1 = s2 = 0
    m = 0xFFFFFFFF
    for i in range(0, len(body), 4):
        w = struct.unpack("<I", body[i:i + 4])[0]
        s1 = (s1 + w) % m
        s2 = (s2 + s1) % m
    c1 = m - ((s1 + s2) % m)
    c2 = m - ((s1 + c1) % m)
    return (c2 << 32) | c1

def apfs_time(ns):
    """A time in nanoseconds from 1970, signed: files can be older."""
    if not ns:
        return None
    if ns >> 63:
        ns -= 1 << 64
    try:
        return (datetime.datetime(1970, 1, 1)
                + datetime.timedelta(microseconds=ns // 1000)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def looks_like_apfs(source):
    d = source.read_at(0, 64)
    return len(d) >= 36 and d[32:36] == NX_MAGIC

# Fixed fields of an apfs_superblock_t read unconditionally (through
# apfs_snap_meta_tree_oid); later fields are read only when present.
APSB_MIN = 160


class ObjHeader:
    __slots__ = ("cksum", "oid", "xid", "type", "subtype", "valid")

    def __init__(self, buf):
        if len(buf) < 32:
            self.valid = False
            self.cksum = self.oid = self.xid = self.type = self.subtype = 0
            return
        self.cksum = struct.unpack("<Q", buf[0:8])[0]
        self.oid, self.xid = struct.unpack("<QQ", buf[8:24])
        self.type, self.subtype = struct.unpack("<II", buf[24:32])
        self.valid = True

    @property
    def kind(self):
        return self.type & OBJECT_TYPE_MASK

class BTreeNode:

    def __init__(self, buf, block_size):
        if len(buf) < 56:
            raise ValueError("APFS B-tree node is truncated (%d bytes)."
                             % len(buf))
        self.buf = buf
        self.hdr = ObjHeader(buf)
        self.flags, self.level = struct.unpack("<HH", buf[32:36])
        self.nkeys = struct.unpack("<I", buf[36:40])[0]
        toc_off, toc_len = struct.unpack("<HH", buf[40:44])
        self.data_start = 56
        self.toc_start = self.data_start + toc_off
        self.toc_len = toc_len
        self.key_start = self.toc_start + toc_len
        self.val_end = len(buf) - (40 if self.flags & BTNODE_ROOT else 0)
        self.fixed = bool(self.flags & BTNODE_FIXED_KV_SIZE)
        self.leaf = bool(self.flags & BTNODE_LEAF)

    def items(self):
        for i in range(self.nkeys):
            if self.fixed:
                at = self.toc_start + i * 4
                if at + 4 > len(self.buf):
                    return
                koff, voff = struct.unpack("<HH", self.buf[at:at + 4])
                klen = None
                vlen = None
            else:
                at = self.toc_start + i * 8
                if at + 8 > len(self.buf):
                    return
                koff, klen, voff, vlen = struct.unpack("<HHHH",
                                                       self.buf[at:at + 8])
            ks = self.key_start + koff
            if klen is None:
                klen = self._fixed_key_len(i)
            key = self.buf[ks:ks + klen]
            ve = self.val_end - voff
            if vlen is None:
                vlen = self._fixed_val_len(i)
            val = self.buf[ve:ve + vlen] if vlen else self.buf[ve:ve + 8]
            yield key, val

    def _fixed_key_len(self, i):
        if self.nkeys < 2 or self.toc_start + 8 > len(self.buf):
            return 16
        a = struct.unpack("<H", self.buf[self.toc_start:self.toc_start + 2])[0]
        b = struct.unpack("<H", self.buf[self.toc_start + 4:
                                         self.toc_start + 6])[0]
        return abs(b - a) or 16

    def _fixed_val_len(self, i):
        if self.nkeys < 2 or self.toc_start + 8 > len(self.buf):
            return 16
        a = struct.unpack("<H", self.buf[self.toc_start + 2:
                                         self.toc_start + 4])[0]
        b = struct.unpack("<H", self.buf[self.toc_start + 6:
                                         self.toc_start + 8])[0]
        return abs(a - b) or 16

def volume_name(superblock):
    return superblock[704:960].split(b"\x00")[0].decode("utf-8", "replace") \
        if len(superblock) >= 960 else ""


# What macOS uses a volume for (apfs_role).
ROLES = {0x001: "System", 0x002: "User", 0x004: "Recovery", 0x008: "VM",
         0x010: "Preboot", 0x020: "Installer", 0x040: "Data",
         0x080: "Baseband", 0x0C0: "Update", 0x100: "XART",
         0x140: "Hardware", 0x180: "Backup", 0x240: "Enterprise",
         0x2C0: "Prelogin"}


def volume_role(superblock):
    if len(superblock) < 966:
        return None
    role = struct.unpack_from("<H", superblock, 964)[0]
    return ROLES.get(role, "0x%X" % role) if role else None


class VolumeReader(OffsetReader):
    """The bytes of a container, opened for one of its volumes. The volumes
    share the container's space, so they are read from the same bytes."""

    def __init__(self, source, offset, size, oid, label="", over=None):
        """`over` reads the container when that is not plainly the image."""
        super().__init__(source, offset, size, label)
        self.apfs_volume = oid
        self.over = over
        self.repaired = getattr(over, "repaired", None)

    def read_at(self, offset, length):
        if self.over is not None:
            return self.over.read_at(offset, length)
        return super().read_at(offset, length)

    def place(self, offset):
        if not 0 <= offset < self.size:
            return None
        return self.offset + offset, self.size - offset


BAD_CHECKPOINT = ("The container's newest description of itself is damaged, so "
                  "an older one was used: the last changes to the volume may "
                  "be missing here.")
BAD_CONTAINER_MAP = ("The map of where the container's volumes are is "
                     "damaged: a whole volume may be missing here.")
BAD_MAP = ("The map of where the volume's parts are is damaged: files and "
           "folders are missing from the listing, or shown wrong.")
BAD_CATALOG = ("The catalog, which lists every file and folder, is damaged: "
               "files and folders are missing from the listing, or shown "
               "wrong.")
BAD_SNAPSHOTS = ("The list of the volume's snapshots is damaged: snapshots may "
                 "be missing here.")
BAD_INODE = ("A file or folder is named, but the record that describes it is "
             "missing: its size, times and content are not known.")


def _object_ok(buf):
    """Whether a block holds an object as it was written. A few programs
    write no checksum, which is not damage in a block that holds something."""
    if len(buf) < 32:
        return False
    stored = struct.unpack("<Q", buf[0:8])[0]
    return stored == fletcher64(buf) and any(buf[8:32]) if stored \
        else any(buf[8:32])


class ApfsContainer:
    def __init__(self, source):
        self.source = source
        self.findings = []
        self.damage = Damage()
        buf = source.read_at(0, 4096)
        if len(buf) < 36 or buf[32:36] != NX_MAGIC:
            raise ValueError("No APFS container superblock (NXSB) at block 0.")
        self.block_size = struct.unpack("<I", buf[36:40])[0]
        if self.block_size not in (4096, 8192, 16384, 32768, 65536):
            raise ValueError("Implausible APFS block size %d" % self.block_size)
        self.nx = self._parse_nx(source.read_at(0, self.block_size))
        latest = self._latest_checkpoint()
        if latest and latest["xid"] > self.nx["xid"]:
            self.findings.append(
                "Block 0 superblock is stale (xid %d); using checkpoint at "
                "block %d (xid %d)." % (self.nx["xid"], latest["block"],
                                        latest["xid"]))
            self.nx = latest
        self.omap = self._load_omap(self.nx["omap_oid"])

    def _parse_nx(self, buf):
        h = ObjHeader(buf)
        d = {
            "xid": h.xid, "oid": h.oid,
            "block_size": struct.unpack("<I", buf[36:40])[0],
            "block_count": struct.unpack("<Q", buf[40:48])[0],
            "incompat": struct.unpack("<Q", buf[64:72])[0],
            "uuid": buf[72:88].hex(),
            "next_oid": struct.unpack("<Q", buf[88:96])[0],
            "next_xid": struct.unpack("<Q", buf[96:104])[0],
            "xp_desc_blocks": struct.unpack("<I", buf[104:108])[0] & 0x7FFFFFFF,
            "xp_desc_base": struct.unpack("<Q", buf[112:120])[0],
            "xp_desc_index": struct.unpack("<I", buf[136:140])[0],
            "xp_desc_len": struct.unpack("<I", buf[140:144])[0],
            "spaceman_oid": struct.unpack("<Q", buf[152:160])[0],
            "omap_oid": struct.unpack("<Q", buf[160:168])[0],
            "reaper_oid": struct.unpack("<Q", buf[168:176])[0],
            "max_file_systems": struct.unpack("<I", buf[180:184])[0],
            "keylocker": struct.unpack_from("<QQ", buf, 1296)
            if len(buf) >= 1312 else (0, 0),
            "block": 0,
        }
        fs_oids = []
        for i in range(min(100, d["max_file_systems"] or 100)):
            at = 184 + i * 8
            if at + 8 > len(buf):
                break
            oid = struct.unpack("<Q", buf[at:at + 8])[0]
            if oid:
                fs_oids.append(oid)
        d["fs_oids"] = fs_oids
        if not self._checksum_ok(buf):
            self.findings.append("Container superblock failed its Fletcher-64 "
                                 "checksum.")
        return d

    def _checksum_ok(self, buf):
        stored = struct.unpack("<Q", buf[0:8])[0]
        return stored == fletcher64(buf)

    def _latest_checkpoint(self):
        base = self.nx["xp_desc_base"]
        count = min(self.nx["xp_desc_blocks"], 2048)
        best, newest = None, 0
        for i in range(count):
            blk = base + i
            buf = self.source.read_at(blk * self.block_size, self.block_size)
            if _object_ok(buf):
                newest = max(newest, ObjHeader(buf).xid)
            if len(buf) < 40 or buf[32:36] != NX_MAGIC:
                continue
            if not self._checksum_ok(buf):
                continue
            d = self._parse_nx(buf)
            d["block"] = blk
            if best is None or d["xid"] > best["xid"]:
                best = d
        # Each description is written after maps that carry its number, and
        # those are still there when it alone is lost.
        if best is not None and newest > max(best["xid"], self.nx["xid"]):
            self.damage.add(BAD_CHECKPOINT)
        return best

    def read_block(self, blk, verify=True, label="", damage=None, text=None):
        """`text` says what it costs if the block is damaged, and `damage`
        where to note it when it is not the container's own."""
        buf = self.source.read_at(blk * self.block_size, self.block_size)
        if text and not _object_ok(buf):
            # An empty Damage is false.
            (self.damage if damage is None else damage).add(
                text, "block %d" % blk)
        if verify and len(buf) >= 32:
            stored = struct.unpack("<Q", buf[0:8])[0]
            if stored and stored != fletcher64(buf):
                self.findings.append(
                    "Checksum mismatch on block %d%s." % (blk, " (" + label + ")"
                                                          if label else ""))
        return buf

    def _load_omap(self, omap_oid):
        if not omap_oid:
            return {}
        buf = self.read_block(omap_oid, label="omap", text=BAD_CONTAINER_MAP)
        if len(buf) < 56:
            return {}
        tree_oid = struct.unpack("<Q", buf[48:56])[0]
        mapping = {}
        self._walk_omap(tree_oid, mapping, seen=set())
        return self._mapped(mapping)

    @staticmethod
    def _mapped(mapping):
        """Without what the newest entry says is gone. Such an entry stays
        while a snapshot needs the older ones."""
        return {oid: v for oid, v in mapping.items()
                if not v[3] & OMAP_VAL_DELETED}

    def _walk_omap(self, node_block, mapping, depth=0, seen=None,
                   damage=None, text=BAD_CONTAINER_MAP, newest=None):
        """`newest` is the last transaction to take entries of: that of a
        snapshot."""
        if seen is None:
            seen = set()
        if depth > 16 or not node_block or node_block in seen:
            return
        seen.add(node_block)
        buf = self.read_block(node_block, label="omap node", damage=damage,
                              text=text)
        if len(buf) < 56:
            self.findings.append("Object map node at block %d is truncated; "
                                 "skipped." % node_block)
            return
        node = BTreeNode(buf, self.block_size)
        for key, val in node.items():
            if len(key) < 16:
                continue
            oid, xid = struct.unpack("<QQ", key[0:16])
            if node.leaf:
                if len(val) < 16 or newest is not None and xid > newest:
                    continue
                flags, size = struct.unpack("<II", val[0:8])
                paddr = struct.unpack("<Q", val[8:16])[0]
                prev = mapping.get(oid)
                if prev is None or xid >= prev[1]:
                    mapping[oid] = (paddr, xid, size, flags)
            else:
                if len(val) >= 8:
                    child = struct.unpack("<Q", val[0:8])[0]
                    self._walk_omap(child, mapping, depth + 1, seen, damage,
                                    text, newest)

    def resolve(self, oid):
        hit = self.omap.get(oid)
        return hit[0] if hit else None

    def superblocks(self):
        """(object number, block, superblock) of each volume that can be
        read, in the container's order."""
        for oid in self.nx["fs_oids"]:
            blk = self.resolve(oid)
            if blk is None:
                self.findings.append("Volume object %d is not in the container "
                                     "object map." % oid)
                continue
            buf = self.read_block(blk, label="volume superblock")
            if len(buf) < 36 or buf[32:36] != APFS_MAGIC:
                self.findings.append("Object %d at block %d is not an APSB."
                                     % (oid, blk))
                continue
            if len(buf) < APSB_MIN:
                self.findings.append("Volume superblock %d at block %d is "
                                     "truncated; skipped." % (oid, blk))
                continue
            yield oid, blk, buf

    def volumes(self):
        return [ApfsVolume(self, buf, blk, oid)
                for oid, blk, buf in self.superblocks()]

    def default_volume(self):
        """The volume the source was opened for (see VolumeReader), else the
        first."""
        want = getattr(self.source, "apfs_volume", None)
        for oid, blk, buf in self.superblocks():
            if want in (None, oid):
                return ApfsVolume(self, buf, blk, oid)
        raise ValueError("APFS container holds no readable volumes.")

    def info(self):
        return {
            "type": "APFS container", "uuid": self.nx["uuid"],
            "block_size": self.block_size,
            "blocks": self.nx["block_count"],
            "transaction": self.nx["xid"],
            "superblock_block": self.nx["block"],
            "volumes": len(self.nx["fs_oids"]),
            "objects_mapped": len(self.omap),
            "findings": list(self.findings),
            "damage": self.damage.texts(),
        }

class ApfsVolume(apfsgone.Lost):
    name = "APFS"
    root_node = 2

    def __init__(self, container, buf, block, oid, snapshot_of=None,
                 newest=None):
        """For a snapshot, the volume it is of, and the transaction it was
        taken at."""
        self.c = container
        self.source = container.source
        self.block_size = container.block_size
        self.cluster_size = self.block_size
        self.data_offset = 0
        self.block = block
        self.oid = oid
        self.findings = []
        self.damage = Damage()
        if len(buf) < APSB_MIN:
            raise ValueError("APFS volume superblock at block %d is truncated "
                             "(%d bytes)." % (block, len(buf)))
        h = ObjHeader(buf)
        self.xid = h.xid
        self.fs_index = struct.unpack("<I", buf[36:40])[0]
        self.features = struct.unpack("<Q", buf[40:48])[0]
        self.incompat = struct.unpack("<Q", buf[56:64])[0]
        self.unmount_time = apfs_time(struct.unpack("<Q", buf[64:72])[0])
        self.reserve_blocks = struct.unpack("<Q", buf[72:80])[0]
        self.alloc_count = struct.unpack("<Q", buf[88:96])[0]
        self.root_tree_type = struct.unpack("<I", buf[116:120])[0]
        # A snapshot has no object map of its own: it is in the volume's.
        self.omap_oid = snapshot_of.omap_oid if snapshot_of is not None \
            else struct.unpack("<Q", buf[128:136])[0]
        self.root_tree_oid = struct.unpack("<Q", buf[136:144])[0]
        self.extentref_oid = struct.unpack("<Q", buf[144:152])[0]
        self.snap_meta_oid = struct.unpack("<Q", buf[152:160])[0]
        self.next_obj_id, self.num_files, self.num_dirs = \
            struct.unpack_from("<QQQ", buf, 176) if len(buf) >= 200 \
            else (0, 0, 0)
        self.uuid = buf[240:256].hex() if len(buf) >= 256 else ""
        self.label = volume_name(buf)
        self.role = volume_role(buf)
        # APFS_FS_UNENCRYPTED in apfs_fs_flags: clear means the volume's
        # metadata and files are encrypted with its volume key.
        self.fs_flags = struct.unpack("<Q", buf[264:272])[0] \
            if len(buf) >= 272 else 1
        self.keys = None
        self.unlocked_by = None
        # The system volume of a Mac since macOS 11: nothing on it changes,
        # each block of its catalog is hashed in the one above it, and where
        # its files are is in a tree of its own.
        self.sealed = bool(self.incompat & INCOMPAT_SEALED) \
            and len(buf) >= 1044
        self.integrity_oid, self.fext_oid, self.fext_type = \
            struct.unpack_from("<QQI", buf, 1024) if self.sealed else (0, 0, 0)

        self.omap = {}
        if self.omap_oid:
            # Named by its block too, not by an object number.
            buf2 = container.read_block(self.omap_oid, label="volume omap",
                                        damage=self.damage, text=BAD_MAP)
            if len(buf2) >= 56:
                tree = struct.unpack("<Q", buf2[48:56])[0]
                container._walk_omap(
                    tree, self.omap, damage=self.damage, text=BAD_MAP,
                    newest=newest)
                self.omap = container._mapped(self.omap)
        # Encrypted when apfs_fs_flags lacks APFS_FS_UNENCRYPTED and the
        # object map marks objects encrypted: both, so a volume whose flag
        # word is merely zero (some tools write none) is not taken as one.
        self.encrypted = not (self.fs_flags & 0x1) and any(
            v[3] & self.OMAP_VAL_ENCRYPTED for v in self.omap.values())
        self._records = None
        self._init_lost()

    def resolve(self, oid):
        hit = self.omap.get(oid)
        return hit[0] if hit else None

    # --- encryption ------------------------------------------------------
    OMAP_VAL_ENCRYPTED = 0x4

    @property
    def locked(self):
        return self.encrypted and self.keys is None

    def _encrypted_blocks(self):
        got = self.__dict__.get("_enc_blocks")
        if got is None:
            got = {v[0] for v in self.omap.values()
                   if v[3] & self.OMAP_VAL_ENCRYPTED}
            self._enc_blocks = got
        return got

    def _hashed_node(self, block, digest):
        """A block of a sealed volume's catalog. It has no checksum: `digest`
        is its hash, from the block above it, or None when that is not
        known."""
        raw = buf = self.source.read_at(block * self.block_size,
                                        self.block_size)
        if self.encrypted and block in self._encrypted_blocks():
            if self.keys is None:
                return b""
            buf = apfskeys.decrypt_sectors(
                self.keys[0], self.keys[1],
                block * self.block_size // apfskeys.SECTOR, raw)
        if len(buf) < self.block_size:
            self.damage.add(BAD_CATALOG, "block %d" % block)
        elif digest and digest not in (self._seal_hash(buf),
                                       self._seal_hash(raw)):
            self.damage.add(BAD_CATALOG, "block %d" % block)
        return buf

    def _seal_hash(self, data):
        return hashlib.new(self._seal()[0], data).digest()

    def _seal(self):
        """(name of the hash, hash of the catalog's first block), either None
        if it is not known."""
        got = self.__dict__.get("_seal_of")
        if got is None:
            got = None, None
            block = self.resolve(self.integrity_oid)
            buf = self._node(self.integrity_oid if block is None else block,
                             label="seal") if self.integrity_oid else b""
            if len(buf) >= 56:
                kind, at = struct.unpack_from("<II", buf, 40)
                name = SEAL_HASHES.get(kind)
                if name in hashlib.algorithms_available:
                    size = hashlib.new(name).digest_size
                    top = buf[at:at + size]
                    got = name, top if len(top) == size and any(top) else None
            self._seal_of = got
        return got

    def _node(self, block, label=""):
        """A block of this volume's own trees: decrypted with the volume key
        when the object map marks it encrypted, then checksummed."""
        if not self.encrypted or block not in self._encrypted_blocks():
            return self.c.read_block(block, label=label, damage=self.damage,
                                     text=BAD_CATALOG)
        if self.keys is None:
            # Ciphertext parses as nonsense; give the tree walk nothing.
            return b""
        raw = self.source.read_at(block * self.block_size, self.block_size)
        buf = apfskeys.decrypt_sectors(
            self.keys[0], self.keys[1],
            block * self.block_size // apfskeys.SECTOR, raw)
        if not _object_ok(buf):
            self.damage.add(BAD_CATALOG, "block %d" % block)
        if len(buf) >= 32:
            stored = struct.unpack("<Q", buf[0:8])[0]
            if stored and stored != fletcher64(buf):
                self.findings.append(
                    "Checksum mismatch on block %d%s after decryption." % (
                        block, " (" + label + ")" if label else ""))
        return buf

    @property
    def data(self):
        """Where file contents are read from: the image, or a decrypting
        view of it once the volume is unlocked."""
        return _DataReader(self)

    def keybag_users(self):
        try:
            _k1, _k2, _how, users = apfskeys.unlock_volume(
                self.source, self.block_size,
                bytes.fromhex(self.c.nx["uuid"]), self.c.nx["keylocker"],
                bytes.fromhex(self.uuid), None)
        except (apfskeys.KeybagError, ValueError, struct.error):
            return []
        return users

    def chip_bound(self):
        """True when every key of the volume is tied to the security chip of
        the Mac it is from: no password opens it anywhere else."""
        users = self.keybag_users()
        return bool(users) and all(u.get("chip") for u in users)

    def locked_note(self):
        return _t("apfs.locked_chip" if self.chip_bound()
                  else "apfs.locked_note")

    def unlock(self, password, progress=None):
        """Unlock with a user password or the recovery key. Returns a result
        shaped like BitLocker's and LUKS's."""
        if not self.encrypted:
            return {"unlocked": True, "encryption": "none",
                    "verified": True, "reason": None}
        if not password:
            return {"unlocked": False, "reason": _t("luks.password_supplied")}
        try:
            k1, k2, how, users = apfskeys.unlock_volume(
                self.source, self.block_size,
                bytes.fromhex(self.c.nx["uuid"]), self.c.nx["keylocker"],
                bytes.fromhex(self.uuid), password, progress)
        except (apfskeys.KeybagError, ValueError, struct.error) as exc:
            return {"unlocked": False,
                    "reason": _t("apfs.keybag_unreadable") % exc}
        if progress:
            progress(1.0)
        if k1 is None:
            if how == "incorrect password" and self.chip_bound():
                return {"unlocked": False, "reason": _t("apfs.chip_key")}
            if how == "incorrect password":
                n = len(users)
                return {"unlocked": False,
                        "reason": _t("filevault.incorrect_password") % (
                            n, "" if n == 1 else "s")}
            return {"unlocked": False,
                    "reason": _t("apfs.keybag_unreadable") % how}
        self.set_keys(k1, k2)
        self.unlocked_by = how
        return {"unlocked": True, "protector": how,
                "encryption": "AES-XTS 128",
                "verified": True, "reason": None}

    def set_keys(self, k1, k2):
        self.keys = (aes.AES(bytes(k1)), aes.AES(bytes(k2)))
        self._raw_keys = bytes(k1) + bytes(k2)
        self._records = None
        self.__dict__.pop("_compressed", None)
        self._keys_lost()

    def export_key(self):
        return getattr(self, "_raw_keys", None)

    def restore_key(self, key):
        if not key or len(key) != 32:
            return False
        prev = self.keys
        self.set_keys(key[:16], key[16:])
        root = self.resolve(self.root_tree_oid)
        buf = self._node(root, "catalog root") if root is not None else b""
        if len(buf) >= 32 and struct.unpack("<Q", buf[0:8])[0] == \
                fletcher64(buf):
            return True
        self.keys = prev
        self._records = None
        self._keys_lost()
        return False

    def _catalog(self):
        if self._records is not None:
            return self._records
        recs = {"inode": {}, "drec": {}, "extent": {}, "dstream": {},
                "xattr": {}}
        root_block = self.resolve(self.root_tree_oid)
        if root_block is None:
            self.findings.append("Catalog root %d is not in the volume object "
                                 "map." % self.root_tree_oid)
            self.damage.add(BAD_CATALOG, "its first block")
            self._records = recs
            return recs
        self._walk_catalog(root_block, recs, seen=set(),
                           digest=self._seal()[1] if self.sealed else None)
        if self.sealed and self.fext_oid:
            block = self.fext_oid if self.fext_type & OBJ_PHYSICAL \
                else self.resolve(self.fext_oid)
            if block is None:
                self.damage.add(BAD_CATALOG, "object %d" % self.fext_oid)
            else:
                self._walk_extents(block, recs["extent"], set())
        self._records = recs
        return recs

    def _walk_extents(self, block, extents, seen, depth=0):
        """The tree that says where the files of a sealed volume are."""
        if depth > 24 or block in seen:
            return
        seen.add(block)
        buf = self._node(block, label="file extent node")
        if len(buf) < 56:
            return
        node = BTreeNode(buf, self.block_size)
        for key, val in node.items():
            if node.leaf:
                if len(key) >= 16 and len(val) >= 16:
                    oid, logical = struct.unpack_from("<QQ", key)
                    length, phys = struct.unpack_from("<QQ", val)
                    extents.setdefault(oid, []).append({
                        "logical": logical,
                        "length": length & 0x00FFFFFFFFFFFFFF,
                        "crypto": length >> 56, "phys": phys,
                        "crypto_id": 0})
            elif len(val) >= 8:
                child = struct.unpack_from("<Q", val)[0]
                if not self.fext_type & OBJ_PHYSICAL:
                    child = self.resolve(child)
                if child is None:
                    self.damage.add(BAD_CATALOG, "block %d" % block)
                else:
                    self._walk_extents(child, extents, seen, depth + 1)

    def _walk_catalog(self, block, recs, depth=0, seen=None, digest=None):
        if seen is None:
            seen = set()
        if depth > 24 or block in seen:
            return
        seen.add(block)
        buf = self._hashed_node(block, digest) if self.sealed \
            else self._node(block, label="catalog node")
        if len(buf) < 56:
            return
        node = BTreeNode(buf, self.block_size)
        if node.leaf:
            self._read_leaf(node, recs)
            return
        for key, val in node.items():
            if len(key) < 8 or len(val) < 8:
                continue
            child_oid = struct.unpack("<Q", val[0:8])[0]
            digest = None
            if node.flags & BTNODE_HASHED:
                # Counted from the first block's own number.
                child_oid += self.root_tree_oid
                digest = self._digest_in(val)
            child = self.resolve(child_oid)
            if child is None:
                self.damage.add(BAD_CATALOG, "object %d" % child_oid)
                child = child_oid
            self._walk_catalog(child, recs, depth + 1, seen, digest)

    def _digest_in(self, val):
        name = self._seal()[0]
        size = hashlib.new(name).digest_size if name else 0
        return val[8:8 + size] if size and len(val) >= 8 + size else None

    def _read_leaf(self, node, recs):
        """Add what a catalog block without further ones below it says."""
        for key, val in node.items():
            if len(key) < 8:
                continue
            packed = struct.unpack("<Q", key[0:8])[0]
            oid = packed & 0x0FFFFFFFFFFFFFFF
            rtype = (packed >> 60) & 0x0F
            if rtype == TYPE_INODE:
                recs["inode"][oid] = self._parse_inode(oid, val)
            elif rtype == TYPE_DIR_REC:
                recs["drec"].setdefault(oid, []).append(
                    self._parse_drec(key, val))
            elif rtype == TYPE_FILE_EXTENT:
                if len(key) >= 16 and len(val) >= 24:
                    logical = struct.unpack("<Q", key[8:16])[0]
                    len_flags = struct.unpack("<Q", val[0:8])[0]
                    phys = struct.unpack("<Q", val[8:16])[0]
                    recs["extent"].setdefault(oid, []).append({
                        "logical": logical,
                        "length": len_flags & 0x00FFFFFFFFFFFFFF,
                        "crypto": len_flags >> 56,
                        "phys": phys,
                        "crypto_id": struct.unpack("<Q", val[16:24])[0],
                    })
            elif rtype == TYPE_DSTREAM_ID:
                recs["dstream"][oid] = val
            elif rtype == TYPE_XATTR:
                recs["xattr"].setdefault(oid, []).append(self._parse_xattr(key,
                                                                          val))

    @staticmethod
    def _parse_xfields(blob):
        out = {}
        if len(blob) < 4:
            return out
        num, used = struct.unpack("<HH", blob[0:4])
        if num > 64:
            return out
        head = 4
        data_at = 4 + num * 4
        for i in range(num):
            at = head + i * 4
            if at + 4 > len(blob):
                break
            xtype, xflags, xsize = struct.unpack("<BBH", blob[at:at + 4])
            field = blob[data_at:data_at + xsize]
            if xtype == 8 and len(field) >= 8:
                out["size"] = struct.unpack("<Q", field[0:8])[0]
                if len(field) >= 16:
                    out["alloced_size"] = struct.unpack("<Q", field[8:16])[0]
            elif xtype == 4:
                out["name"] = field.split(b"\x00")[0].decode("utf-8", "replace")
            elif xtype == 14 and len(field) >= 8:
                out["sparse_bytes"] = struct.unpack("<Q", field[0:8])[0]
            data_at += xsize + (-xsize % 8)
        return out

    @classmethod
    def _parse_inode(cls, oid, v):
        if len(v) < 92:
            return {"oid": oid}
        parent, private = struct.unpack("<QQ", v[0:16])
        create, mod, change, access = struct.unpack("<QQQQ", v[16:48])
        flags = struct.unpack("<Q", v[48:56])[0]
        nchildren = struct.unpack("<i", v[56:60])[0]
        bsd_flags = struct.unpack("<I", v[68:72])[0]
        owner, group = struct.unpack("<II", v[72:80])
        mode = struct.unpack("<H", v[80:82])[0]
        xf = cls._parse_xfields(v[92:])
        return {
            "oid": oid, "parent": parent, "private_id": private,
            "size": xf.get("size"), "alloced_size": xf.get("alloced_size"),
            "xname": xf.get("name"),
            "created": apfs_time(create), "modified": apfs_time(mod),
            "changed": apfs_time(change), "accessed": apfs_time(access),
            "flags": flags, "nchildren": nchildren, "mode": mode,
            "uid": owner, "gid": group, "bsd_flags": bsd_flags,
            "is_dir": (mode & 0xF000) == 0x4000,
        }

    @staticmethod
    def _parse_drec(key, val):
        name = ""
        if len(key) >= 12:
            packed = struct.unpack("<I", key[8:12])[0]
            nlen = packed & 0x3FF
            name = key[12:12 + nlen].split(b"\x00")[0].decode("utf-8", "replace")
        file_id = struct.unpack("<Q", val[0:8])[0] if len(val) >= 8 else 0
        added = apfs_time(struct.unpack("<Q", val[8:16])[0]) \
            if len(val) >= 16 else None
        flags = struct.unpack("<H", val[16:18])[0] if len(val) >= 18 else 0
        return {"name": name, "file_id": file_id, "added": added,
                "kind": flags & 0x0F}

    # Extended-attribute value flags (j_xattr_val_t).
    XATTR_DATA_STREAM = 0x0001
    XATTR_DATA_EMBEDDED = 0x0002

    @staticmethod
    def _parse_xattr(key, val):
        name = ""
        if len(key) >= 10:
            nlen = struct.unpack("<H", key[8:10])[0]
            name = key[10:10 + nlen].split(b"\x00")[0].decode("utf-8", "replace")
        out = {"name": name, "size": len(val)}
        if len(val) >= 4:
            flags, xdata_len = struct.unpack_from("<HH", val, 0)
            if flags & ApfsVolume.XATTR_DATA_EMBEDDED:
                data = val[4:4 + xdata_len]
                if len(data) == xdata_len:
                    out["size"] = xdata_len
                    out["value"] = data
            elif flags & ApfsVolume.XATTR_DATA_STREAM and len(val) >= 20:
                # xattr_dstream: the object the value's extents are filed
                # under, then that stream's size.
                out["stream_id"], out["size"] = struct.unpack_from(
                    "<QQ", val, 4)
        return out

    @staticmethod
    def _stream_id(oid, recs):
        """What the extents of an inode's content are filed under. It is the
        inode's own number only until the file is cloned, or changes its
        content with another (as programs do that save safely): then the
        inode names another one."""
        ino = recs["inode"].get(oid)
        return (ino or {}).get("private_id") or oid

    def _size_of(self, oid, recs):
        ino = recs["inode"].get(oid)
        if ino and ino.get("size") is not None:
            return ino["size"]
        ext = recs["extent"].get(self._stream_id(oid, recs)) or []
        return sum(e["length"] for e in ext)

    def _compression(self, oid, ino, recs, entry):
        """Note on `entry` that the file is transparently compressed
        (UF_COMPRESSED and a com.apple.decmpfs attribute), and take its
        size, as macOS shows it, from the header."""
        header = self._compression_header(oid, recs)
        if header is None:
            entry["compression_damaged"] = True
            return
        entry["compression"] = decmpfs.describe(header)
        entry["uncompressed_size"] = header["size"]
        if header["supported"]:
            # Without the bytes: an entry goes to the screen and comes back
            # as text.
            entry["_decmpfs"] = decmpfs.without_payload(header)
        else:
            entry["compression_unsupported"] = True
        entry["size"] = header["size"]

    def _compression_header(self, oid, recs):
        """The decmpfs header of a file, with the bytes that follow it."""
        header = None
        for x in recs["xattr"].get(oid, ()):
            if x["name"] == DECMPFS_XATTR:
                header = decmpfs.parse_header(self._decmpfs_value(x))
        return header

    def _decmpfs_value(self, x):
        """The value of a com.apple.decmpfs attribute, which macOS also
        keeps in a stream of its own, however short it is."""
        size = x["size"]
        if "stream_id" not in x or size > decmpfs.MAX_ATTRIBUTE:
            return x.get("value")
        value = read_runs(self.data, self.runs(x["stream_id"], size), 0, size)
        return value if len(value) == size else None

    @staticmethod
    def _content_known(entry):
        """Refuse a compressed file whose content cannot be had. It is not an
        empty file."""
        if entry.get("compression_unsupported"):
            raise ValueError(_t("apfs.compressed_unread")
                             % entry["compression"])
        if entry.get("size"):
            return
        if entry.get("compression_damaged"):
            raise ValueError(_t("hfsplus.compressed_lost"))

    def _resource_fork(self, oid, recs):
        """(read(off, n), size) over the file's com.apple.ResourceFork
        attribute, or (None, 0) when it has none."""
        for x in recs["xattr"].get(oid, ()):
            if x["name"] != RESOURCE_FORK_XATTR:
                continue
            if "value" in x:
                data = x["value"]
                return (lambda off, n: data[off:off + n]), len(data)
            if "stream_id" in x:
                stream, size = x["stream_id"], x["size"]
                runs = self.runs(stream, size)
                return (lambda off, n: read_runs(
                    self.data, runs, off, min(n, max(0, size - off)))), size
        return None, 0

    def _decompressed(self, entry):
        """The decmpfs reader for a compressed file (None for any other);
        raises DecmpfsError if its compressed data cannot be laid out."""
        header = entry.get("_decmpfs")
        if header is None:
            return None
        key = entry.get("oid")
        cache = self.__dict__.setdefault("_compressed", {})
        got = cache.get(key)
        if got is None:
            recs = self._records_of()
            reader, size = self._resource_fork(key, recs)
            if not header["in_resource_fork"]:
                header = self._compression_header(key, recs)
            got = decmpfs.Compressed(header, reader, size)
            if len(cache) >= 8:
                cache.clear()
            cache[key] = got
        return got

    def listdir(self, oid=ROOT_DIR_OID, path="/"):
        recs = self._records_of()
        oid = oid or ROOT_DIR_OID
        out = []
        lost = unsupported = 0
        names = self._catalog()["drec"].get(oid, [])
        count = len(names)
        for i, d in enumerate(names + (self._lost or {}).get(oid, [])):
            ino = recs["inode"].get(d["file_id"], {})
            if not ino and not self.locked and i < count:
                self.damage.add(BAD_INODE, "object %d" % d["file_id"],
                                "apfs:%d" % d["file_id"])
            is_dir = ino.get("is_dir", d["kind"] == 4)
            size = 0 if is_dir else self._size_of(d["file_id"], recs)
            out.append({
                "name": d["name"], "path": path.rstrip("/") + "/" + d["name"],
                "oid": d["file_id"], "is_dir": is_dir,
                "deleted": i >= count,
                "size": size,
                "created": ino.get("created"), "modified": ino.get("modified"),
                "accessed": ino.get("accessed"), "changed": ino.get("changed"),
                "added": d["added"],
                "uid": ino.get("uid"), "gid": ino.get("gid"),
                "streams": [{"name": x["name"], "size": x["size"]}
                            for x in recs["xattr"].get(d["file_id"], [])],
                "id": "apfs:%d" % d["file_id"],
            })
            if i >= count and not ino:
                out[-1]["name_only"] = True
            if (ino.get("mode") or 0) & 0xF000 == 0xA000:
                out[-1]["type"] = "symlink"
                # Where it leads is in an attribute, not in its content.
                for x in recs["xattr"].get(d["file_id"], ()):
                    if x["name"] == "com.apple.fs.symlink" \
                            and x.get("value"):
                        out[-1]["link_target"] = x["value"].split(
                            b"\0")[0].decode("utf-8", "replace")
        for e in out:
            if not e["is_dir"] and not self.locked \
                    and recs["inode"].get(e["oid"], {}).get("bsd_flags", 0) \
                    & UF_COMPRESSED:
                self._compression(e["oid"], recs["inode"][e["oid"]], recs, e)
                lost += bool(e.get("compression_damaged"))
                unsupported += bool(e.get("compression_unsupported"))
        if unsupported and _t("apfs.compression_unsupported") not in self.findings:
            self.findings.append(_t("apfs.compression_unsupported"))
        if lost and _t("apfs.compression_damaged") not in self.findings:
            self.findings.append(_t("apfs.compression_damaged"))
        if oid == ROOT_DIR_OID:
            out += self._lost_top(path)
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        return out

    def runs(self, oid, size=None):
        """The extents of a file; with `size`, those of a stream, which has
        no inode, by its own number."""
        recs = self._records_of()
        if size is None:
            size = self._size_of(oid, recs)
            oid = self._stream_id(oid, recs)
        ext = sorted(recs["extent"].get(oid, []), key=lambda e: e["logical"])
        out = []
        remaining, at = size, 0
        for e in ext:
            if e["logical"] < at:
                continue                # a damaged record: nothing overlaps
            if e["logical"] > at:
                # A hole has a record of its own here, so this is lost.
                n = e["logical"] - at
                out.append({"offset": 0, "length": n, "block": 0,
                            "blocks": max(1, n // self.block_size),
                            "logical": at, "sparse": True, "unknown": True,
                            "used": max(0, min(n, remaining))})
                remaining -= n
            at = e["logical"] + e["length"]
            out.append({
                "offset": e["phys"] * self.block_size,
                "length": e["length"],
                "block": e["phys"],
                "blocks": max(1, e["length"] // self.block_size),
                "logical": e["logical"],
                "sparse": e["phys"] == 0,
                "used": max(0, min(e["length"], remaining)),
            })
            if self.encrypted:
                out[-1]["crypto_id"] = e.get("crypto_id", 0)
            remaining -= e["length"]
        return out

    def read_file(self, entry, max_bytes=None, stream=""):
        if stream:
            raise UnsupportedStream("APFS", stream)
        self._content_known(entry)
        if "_decmpfs" in entry:
            comp = self._decompressed(entry)
            return comp.read_at(0, comp.size if max_bytes is None
                                else min(comp.size, max_bytes))
        oid = entry.get("oid")
        if oid is None or not self.locked \
                and oid not in self._records_of()["inode"]:
            if entry.get("deleted"):
                raise ValueError(apfsgone.NO_INODE.strip())
            return no_record(entry)
        size = entry.get("size") or self._size_of(oid, self._records_of())
        limit = size if max_bytes is None else min(size, max_bytes)
        self._gone_known(oid, limit, size)
        out = bytearray()
        for r in self.runs(oid):
            if len(out) >= limit:
                break
            take = min(r["length"], limit - len(out))
            known(r, len(out))
            if r["sparse"]:
                out += b"\x00" * take
            else:
                out += self.data.read_run(r, 0, take)
        if not self.locked:
            short_read(self.damage, entry, len(out), limit)
        return bytes(out[:limit])

    def read_range(self, entry, off, length, stream=""):
        if stream:
            raise UnsupportedStream("APFS", stream)
        self._content_known(entry)
        if "_decmpfs" in entry:
            return self._decompressed(entry).read_at(off, length)
        oid = entry.get("oid")
        if oid is None or not self.locked \
                and oid not in self._records_of()["inode"]:
            if entry.get("deleted"):
                raise ValueError(apfsgone.NO_INODE.strip())
            return no_record(entry)
        size = entry.get("size") or self._size_of(oid, self._records_of())
        self._gone_known(oid, min(off + length, size), size)
        return read_runs(self.data, self.runs(oid), off,
                         min(length, max(0, size - off)))

    def stat(self, entry):
        recs = self._records_of()
        oid = entry.get("oid")
        if oid == apfsgone.NODE:
            return self._lost_stat()
        ino = recs["inode"].get(oid, {})
        info = {
            "filesystem": "APFS", "cluster_size": self.block_size,
            "object_id": oid, "parent": ino.get("parent"),
            "private_id": ino.get("private_id"),
            "mode": "0o%o" % ino.get("mode", 0),
            "uid": ino.get("uid"), "gid": ino.get("gid"),
            "volume": self.label,
        }
        if not entry.get("is_dir"):
            runs = self.runs(oid)
            if runs:
                info["runs"] = runs
                size = entry.get("size") or 0
                tail = size % self.block_size
                last = runs[-1]
                if tail and not last["sparse"]:
                    info["slack"] = {
                        "offset": last["offset"] + last["used"],
                        "length": self.block_size - tail}
            else:
                info["note"] = ("No file extents. The content may be stored in "
                                "an extended attribute, as that of compressed "
                                "files often is.")
        if self.locked:
            info["note"] = self.locked_note()
        if recs["xattr"].get(oid):
            info["xattrs"] = xattr_mod.for_client(recs["xattr"][oid])
        if ino and ino.get("size") is None \
                and recs["extent"].get(self._stream_id(oid, recs)):
            info["note"] = ("No data stream field on this inode, so the size "
                            "shown is the total of its extents and is rounded "
                            "up to the block size.")
        if entry.get("compression"):
            info["compression"] = {
                "codec": entry["compression"],
                "uncompressed_size": entry["uncompressed_size"]}
            info["note"] = self._compression_note(entry, info)
        elif entry.get("compression_damaged"):
            info["note"] = _t("apfs.compressed_no_header" if entry.get("size")
                              else "hfsplus.compressed_lost")
        if entry.get("deleted") and self._is_gone(oid):
            info["recovery"] = self._gone_text(entry)
        return info

    def _compression_note(self, entry, info):
        if entry.get("compression_unsupported"):
            return _t("apfs.compressed_unread") % entry["compression"]
        try:
            comp = self._decompressed(entry)
            comp.read_at(0, 1)
        except decmpfs.DecmpfsError as exc:
            return _t("apfs.compressed_failed") % (entry["compression"], exc)
        text = _t("apfs.compressed") % entry["compression"]
        if comp.findings:
            info["compression"]["findings"] = list(comp.findings)
            text += " " + " ".join(comp.findings)
        return text

    def damage_texts(self):
        return self.c.damage.texts() + self.damage.texts()

    def info(self):
        return {
            "type": "APFS", "label": self.label, "uuid": self.uuid,
            "cluster_size": self.block_size, "block_size": self.block_size,
            "container": self.c.nx["uuid"],
            "transaction": self.xid,
            "files": self.num_files, "directories": self.num_dirs,
            "blocks_allocated": self.alloc_count,
            "last_unmount": self.unmount_time,
            "encrypted": self.encrypted,
            "locked": self.locked,
            "role": self.role,
            "catalog_root": self.root_tree_oid,
            "objects_mapped": len(self.omap),
            "findings": list(self.c.findings) + list(self.findings),
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        """What the files of every volume of the container use: the volumes
        share one space, so what this one does not use may be another's."""
        out = []
        for v in [self] + [v for v in self.c.volumes() if v.oid != self.oid]:
            for ext in v._catalog()["extent"].values():
                for e in ext:
                    if e["phys"]:
                        at = e["phys"] * self.block_size
                        out.append((at, at + e["length"]))
        return out

    def snapshots(self):
        if not self.snap_meta_oid:
            return []
        recs = []
        names = {}
        # This tree, its nodes and the snapshots' superblocks are named by
        # their block. The same number may be an object's in the map.
        root = self.snap_meta_oid
        buf = self._node(root, label="snapshot metadata tree")
        if (len(buf) < 56
                or ObjHeader(buf).kind not in (OBJ_BTREE, OBJ_BTREE_NODE)):
            self.damage.add(BAD_SNAPSHOTS, "block %d" % root)
            return []
        self._walk_snap_meta(root, recs, names, seen=set())
        by_xid = {xid: name for name, xid in names.items()}
        for r in recs:
            r["name"] = r["name"] or by_xid.get(r["xid"]) or ""
        recs = [r for r in recs if r["name"]]
        recs.sort(key=lambda r: r["created_at"] or "", reverse=True)
        return recs

    def _walk_snap_meta(self, block, recs, names, depth=0, seen=None):
        if seen is None:
            seen = set()
        if depth > 24 or block in seen:
            return
        seen.add(block)
        buf = self._node(block, label="snapshot metadata node")
        if len(buf) < 56:
            return
        node = BTreeNode(buf, self.block_size)
        for key, val in node.items():
            if len(key) < 8:
                continue
            packed = struct.unpack("<Q", key[0:8])[0]
            oid = packed & 0x0FFFFFFFFFFFFFFF
            rtype = (packed >> 60) & 0x0F
            if not node.leaf:
                if len(val) >= 8:
                    child = struct.unpack("<Q", val[0:8])[0]
                    self._walk_snap_meta(child, recs, names, depth + 1, seen)
                continue
            if rtype == TYPE_SNAP_METADATA:
                r = self._parse_snap_meta(oid, val)
                if r:
                    recs.append(r)
            elif rtype == TYPE_SNAP_NAME:
                name = self._snap_name_key(key)
                if name and len(val) >= 8:
                    names[name] = struct.unpack("<Q", val[0:8])[0]

    @staticmethod
    def _parse_snap_meta(xid, val):
        if len(val) < 0x32:
            return None
        extentref, sblock = struct.unpack("<QQ", val[0x00:0x10])
        create, change = struct.unpack("<QQ", val[0x10:0x20])
        inum = struct.unpack("<Q", val[0x20:0x28])[0]
        extentref_type, flags = struct.unpack("<II", val[0x28:0x30])
        name_len = struct.unpack("<H", val[0x30:0x32])[0]
        name = ""
        if name_len:
            raw = val[0x32:0x32 + name_len - 1]
            name = raw.split(b"\x00")[0].decode("utf-8", "replace")
        return {
            "name": name, "xid": xid,
            "created_at": apfs_time(create), "changed_at": apfs_time(change),
            "inum": inum, "sblock_oid": sblock,
            "extentref_tree_oid": extentref,
            "extentref_tree_type": extentref_type, "flags": flags,
            "dataless": bool(flags & SNAP_META_DATALESS),
            "merge_in_progress":
                bool(flags & SNAP_META_MERGE_IN_PROGRESS),
        }

    @staticmethod
    def _snap_name_key(key):
        if len(key) < 10:
            return ""
        nlen = struct.unpack("<H", key[8:10])[0]
        return key[10:10 + nlen].split(b"\x00")[0].decode("utf-8", "replace")

    def snapshot_volume(self, name):
        for r in self.snapshots():
            if r["name"] == name:
                break
        else:
            raise ValueError("No snapshot named %r on this volume." % name)
        if r["dataless"]:
            raise ValueError("Snapshot %r is dataless: its file contents "
                             "were removed, only metadata remains." % name)
        blk = r["sblock_oid"]
        buf = self.c.read_block(blk, label="snapshot superblock")
        if len(buf) < APSB_MIN or buf[32:36] != APFS_MAGIC:
            raise ValueError("Snapshot %r: object %d is not a readable "
                             "volume superblock." % (name, r["sblock_oid"]))
        v = ApfsVolume(self.c, buf, blk, r["sblock_oid"], snapshot_of=self,
                       newest=r["xid"])
        if self.keys is not None and v.encrypted:
            v.keys = self.keys
            v._raw_keys = self._raw_keys
        v.snap_name = name
        v._lost = {}            # what is deleted is told of the volume itself
        v.snapshot_xid = r["xid"]
        return v


class _DataReader:
    """File contents of an encrypted, unlocked volume. Each extent carries
    a crypto_id: the XTS tweak of its first block, counted in blocks and
    turned into 512-byte sector numbers (as libfsapfs does)."""

    def __init__(self, vol):
        self.v = vol

    def read_at(self, offset, length):
        return self.v.source.read_at(offset, length)

    def read_run(self, run, skip, take):
        v = self.v
        if not v.encrypted or v.keys is None or "crypto_id" not in run:
            return v.source.read_at(run["offset"] + skip, take)
        bs = v.block_size
        first = skip - skip % bs
        n = ((skip + take) - first + bs - 1) // bs * bs
        raw = v.source.read_at(run["offset"] + first, n)
        if len(raw) < n:
            raw += bytes(n - len(raw))
        tweak = (run["crypto_id"] + first // bs) * (bs // apfskeys.SECTOR)
        plain = apfskeys.decrypt_sectors(v.keys[0], v.keys[1], tweak, raw)
        head = skip - first
        return plain[head:head + take]


class ApfsVault:
    """An encrypted APFS volume presented the way Strata presents a
    BitLocker or LUKS volume, so the same unlock flow serves it. Unlike
    those, nothing sits under the filesystem: APFS encrypts its own tree
    nodes and file extents, so the unlocked volume is the filesystem."""

    def __init__(self, source, size=None):
        self.source = source
        self.size = size if size is not None else getattr(source, "size", 0)
        self.container = ApfsContainer(source)
        self.volume = self.container.default_volume()
        self.valid = True
        self.plaintext_size = self.size

    @property
    def encrypted(self):
        return self.volume.encrypted

    @property
    def unlocked(self):
        return not self.volume.locked

    @property
    def filesystem(self):
        return self.volume

    def unlock(self, password, progress=None):
        return self.volume.unlock(password, progress=progress)

    def export_key(self):
        return self.volume.export_key()

    def restore_key(self, key):
        return self.volume.restore_key(key)

    def read(self, offset, length):
        raise ValueError(_t("apfs.no_plaintext_device"))

    def info(self):
        users = self.volume.keybag_users()
        findings = []
        if self.encrypted and not users:
            findings.append(_t("apfs.no_unlock_records"))
        elif self.volume.chip_bound():
            findings.append(_t("apfs.chip_key"))
        return {
            "type": "apfs",
            "valid": True,
            "volume": self.volume.label,
            "volume_uuid": self.volume.uuid,
            "volume_count": len(self.container.nx["fs_oids"]),
            "encryption": "AES-XTS",
            "users": users,
            "recoverable": bool(users),
            "accepts": sorted({u["kind"] for u in users}),
            "findings": findings,
        }


def open_vault(source, size=None):
    """An ApfsVault when the container's volume is encrypted, else None."""
    try:
        v = ApfsVault(source, size)
    except (ValueError, struct.error, IndexError):
        return None
    return v if v.encrypted else None
