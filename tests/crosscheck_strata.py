"""What Strata reports, in the form crosscheck_lib compares.

Every function goes through the same engine entry points the application uses
(ewf.open_image, volume.scan, fs.open_fs, and the walker that search, hashing
and indexing share), not a private shortcut, so what is compared is what an
examiner would be shown."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crosscheck_lib as lib                                  # noqa: E402
from engine import ewf, filesearch, volume                    # noqa: E402
from engine.fs.ntfs import open_fs                            # noqa: E402

# The class name of the image object Strata made -> the format it read.
FORMATS = {
    "EwfImage": "ewf", "Ewf2Image": "ewf", "RawImage": "raw", "VhdImage": "vhd",
    "VhdxImage": "vhdx", "VmdkImage": "vmdk", "Qcow2Image": "qcow2",
    "VdiImage": "vdi", "DmgImage": "dmg", "Aff4Image": "aff4",
    "Ad1Image": "ad1", "RaidImage": "raid", "LogicalImage": "logical",
}

# fs.name -> the key references are registered under
FS_KINDS = (("NTFS", "ntfs"), ("EXFAT", "exfat"), ("EXT", "ext"),
            ("HFS+", "hfsplus"), ("HFSX", "hfsplus"), ("HFS", "hfs"),
            ("APFS", "apfs"), ("FAT", "fat"))


def image_format(img):
    return FORMATS.get(type(img).__name__, type(img).__name__.lower())


def fs_kind(fs):
    name = (getattr(fs, "name", "") or "").upper()
    for prefix, kind in FS_KINDS:
        if name.startswith(prefix):
            return kind
    return None


def detected_kind(detected):
    """The reference key for what volume.scan says a partition holds."""
    name = (detected or "").upper()
    for prefix, kind in FS_KINDS:
        if name.startswith(prefix):
            return kind
    return None


def open_image(path):
    return ewf.open_image(path)


def container(img, plan, chunk=lib.CHUNK):
    return lib.disk_observation(img.read_at, img.size, plan, chunk)


def partitions(img):
    """The partition table Strata found: its scheme ("GPT", "MBR", or
    whatever volume.scan says) and the partitions in it, one dict each, with
    what a reference partition reader also reports. Extended (container)
    entries of an MBR are not partitions and are left out."""
    layout = volume.scan(img)
    schemes = set(p.get("scheme") for p in layout["partitions"]
                  if p.get("scheme") in ("GPT", "MBR", "APM"))
    scheme = schemes.pop() if len(schemes) == 1 else None
    out = []
    for p in layout["partitions"]:
        if p.get("allocated") is False or p.get("scheme") != scheme \
                or p.get("container"):
            continue
        if p.get("type") == "Apple_partition_map":
            continue            # the map itself: no reference lists it
                                # as a partition in use
        out.append({"index": p["index"], "offset": p["offset"],
                    "size": p["size"], "type": p["type_id"],
                    "identifier": p.get("guid")})
    return scheme, layout, out


def open_partition(img, offset, size):
    return open_fs(ewf.OffsetReader(img, offset, size))


def _read(fs, entry, limit, stream=""):
    try:
        data = fs.read_file(entry, limit, stream=stream) if stream \
            else fs.read_file(entry, limit)
    except Exception as exc:                       # noqa: BLE001
        return "error:" + type(exc).__name__
    return lib.sha(data or b"")


def _named_streams(fs, e, hash_bytes):
    streams = {}
    if hasattr(fs, "streams"):
        try:
            for s in fs.streams(e):
                if not s.get("default"):
                    streams[s["name"]] = (
                        s["size"], _read(fs, e, hash_bytes, s["name"]))
        except Exception:                          # noqa: BLE001
            pass
    return streams


def tree(fs, hash_bytes, budget=500000):
    """Every live file and folder, as the shared walker finds them."""
    root = getattr(fs, "root_node", 0)
    entries = filesearch.collect(fs, root, budget=budget)
    skipped = []                       # a deleted folder's contents are too
    out = []
    for e in entries:
        path = e.get("path") or ""
        if e.get("deleted") or any(path.startswith(s + "/") for s in skipped):
            if e.get("is_dir"):
                skipped.append(path)
            continue
        if e.get("type") == "symlink":
            out.append(lib.entry_observation(path, "link"))
            continue
        streams = _named_streams(fs, e, hash_bytes)
        if e.get("is_dir"):            # NTFS folders can carry streams too
            out.append(lib.entry_observation(path, "dir", streams=streams))
            continue
        size = e.get("size") or 0
        if e.get("resource_size"):
            streams["rsrc"] = (e["resource_size"],
                               _read(fs, e, hash_bytes, "rsrc"))
        out.append(lib.entry_observation(
            path, "file", size, _read(fs, e, min(size, hash_bytes))
            if size else lib.sha(b""), streams))
    return out


class Snapshot(object):
    """One shadow copy: what the record says of it, and its content."""
    bytes_per_sector = 512

    def __init__(self, record, reader):
        self.record = record
        self._reader = reader
        self.size = reader.size

    def read_at(self, offset, length):
        return self._reader.read_at(offset, length)


def snapshots(img, offset, size):
    """The volume's shadow copies, as the application opens them."""
    from engine import vss
    region = ewf.OffsetReader(img, offset, size)
    report = vss.snapshots(region)
    if report["findings"]:
        raise ValueError("; ".join(report["findings"]))
    out, cache = [], {}
    for i, s in enumerate(report["snapshots"]):
        out.append(Snapshot(
            {"id": s["id"], "created": s["created_at"],
             "size": s["volume_size"], "copy_id": s.get("copy_id"),
             "copy_set_id": s.get("copy_set_id")},
            vss.open_snapshot(region, i, cache)))
    return out


ENCRYPTED = {"BITLOCKER": "bitlocker", "LUKS": "luks",
             "CORE STORAGE": "filevault"}


def encryption_kind(detected):
    return ENCRYPTED.get((detected or "").upper())


class Plaintext(object):
    """The decrypted volume as Strata's application reads it (the reader
    behind an unlocked partition), with read_at and a size."""

    def __init__(self, vault, size):
        from engine.server import DecryptedReader
        self.vault = vault
        self.size = min(size, getattr(vault, "plaintext_size", size))
        self._reader = DecryptedReader(vault, self.size)

    def read_at(self, offset, length):
        return self._reader.read_at(offset, length)


def unlock(img, offset, size, kind, how):
    """Strata's decrypted view of the encrypted partition at `offset`, given
    `how` ({"kind": password|recovery|bek|clear, "secret", "secret_hex",
    "bek_path"}); raises ValueError with Strata's reason if it will not
    unlock."""
    from engine import bitlocker, filevault, luks
    src = ewf.OffsetReader(img, offset, size)
    if kind == "filevault":
        vault = filevault.CoreStorage(src, size)
        if how.get("wipekey_path"):
            with open(how["wipekey_path"], "rb") as fh:
                if not vault.set_wipekey(fh.read(1 << 20)):
                    raise ValueError("the wipekey file does not decrypt")
        r = vault.unlock(how.get("secret", ""))
    elif kind == "bitlocker":
        vault = bitlocker.BitLocker(src, size)
        bek = None
        if how.get("kind") == "bek":
            with open(how["bek_path"], "rb") as fh:
                bek = bitlocker.parse_bek_file(fh.read(4096))
        r = vault.unlock(how.get("secret", ""), bek_key=bek)
    else:
        vault = luks.Luks(src, size)
        secret = bytes.fromhex(how["secret_hex"]) if how.get("secret_hex") \
            else how.get("secret", "")
        r = vault.unlock(secret)
    if not r.get("unlocked"):
        raise ValueError(r.get("reason") or "not unlocked")
    return Plaintext(vault, size)


def unlock_fs(fs, how):
    """Unlock a filesystem that encrypts itself (APFS) in place; raises
    ValueError with Strata's reason if it will not unlock."""
    if not getattr(fs, "encrypted", False):
        return
    r = fs.unlock(how.get("secret", ""))
    if not r.get("unlocked"):
        raise ValueError(r.get("reason") or "not unlocked")
