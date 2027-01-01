import binascii
import struct
import uuid
from . import bsdlabel
from . import entropy as entropy_mod

MBR_TYPES = {
    0x00: "Empty", 0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Extended",
    0x06: "FAT16", 0x07: "NTFS / exFAT / HPFS", 0x0B: "FAT32 CHS",
    0x0C: "FAT32 LBA", 0x0E: "FAT16 LBA", 0x0F: "Extended LBA",
    0x11: "Hidden FAT12", 0x42: "Windows dynamic disk",
    0x82: "Linux swap", 0x83: "Linux", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xA6: "OpenBSD", 0xA8: "Apple UFS",
    0xA9: "NetBSD",
    0xAF: "Apple HFS/HFS+", 0xEE: "GPT protective", 0xEF: "EFI System",
    0xFD: "Linux RAID",
}

GPT_GUIDS = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
    "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3": "Windows dynamic disk database",
    "af9b60a0-1431-4f62-bc68-3311714a69ad": "Windows dynamic disk",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "e75caf8f-f680-4cee-afa3-b001e56efc2d": "Windows Storage Spaces",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "83bd6b9d-7f41-11dc-be0b-001560b84f0f": "FreeBSD boot",
    "516e7cb4-6ecf-11d6-8ff8-00022d09712b": "FreeBSD data",
    "516e7cb5-6ecf-11d6-8ff8-00022d09712b": "FreeBSD swap",
    "516e7cb6-6ecf-11d6-8ff8-00022d09712b": "FreeBSD UFS",
    "49f48d32-b10e-11dc-b99b-0019d1879648": "NetBSD swap",
    "49f48d5a-b10e-11dc-b99b-0019d1879648": "NetBSD FFS (UFS)",
    "824cc7a0-36a8-11e3-890a-952519ad3f61": "OpenBSD data (UFS)",
    "516e7cba-6ecf-11d6-8ff8-00022d09712b": "FreeBSD ZFS",
    # Named after Solaris's /usr; ZFS on Linux, macOS and NASes uses it.
    "6a898cc3-1dd2-11b2-99a6-080020736631": "ZFS (Solaris /usr)",
    "6a945a3b-1dd2-11b2-99a6-080020736631": "Solaris reserved",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
    "53746f72-6167-11aa-aa11-00306543ecac": "Apple Core Storage",
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot",
}

GENERIC_TYPES = {
    "Microsoft Basic Data", "Linux filesystem", "Apple HFS/HFS+",
    "Unknown GUID", "Empty", "Apple_HFS", "Apple_UNIX_SVR2", "Apple_Boot",
    "Apple_Recovery",
}

# What a type is ordinarily used for beyond what its name says, by the start
# of the name of what is found. Only something else is worth a remark.
LINUX_VOLUMES = ("ext", "XFS", "Btrfs", "LUKS", "LVM2", "ZFS", "EROFS")
ORDINARY = {
    "Windows Recovery": ("NTFS",),
    "NTFS / exFAT / HPFS": ("BitLocker",),
    "FAT32 LBA": ("BitLocker",), "FAT32 CHS": ("BitLocker",),
    "EFI System": ("FAT",),
    "Linux": LINUX_VOLUMES,
    # A mirror whose own record is at its end looks like what is on it.
    "Linux RAID": LINUX_VOLUMES,
    "Linux LVM": ("LVM2",),
    "Apple HFS+": ("HFSX",),
    "FreeBSD": ("UFS", "ZFS"), "OpenBSD": ("UFS",), "NetBSD": ("UFS",),
}

# Types that by their nature hold no filesystem.
NO_FILES = {
    "Microsoft Reserved": "Windows makes this partition for its own use, and "
                          "never puts a filesystem on it.",
    "BIOS boot": "This partition holds a part of the boot loader and no "
                 "filesystem.",
    "FreeBSD boot": "This partition holds a part of the boot loader and no "
                    "filesystem.",
    "Solaris reserved": "Made beside a ZFS partition for the system's own "
                        "use. It holds no filesystem.",
}

def _is_ordinary(declared, detected):
    return detected in declared or declared in GENERIC_TYPES or \
        declared.startswith("Unknown (0x") or \
        detected.startswith(ORDINARY.get(declared, "\0")) or \
        (detected.startswith("UFS") and "UFS" in declared)

VBR_SIGS = [
    (3, b"NTFS    ", "NTFS"),
    (3, b"EXFAT   ", "exFAT"),
    (3, b"-FVE-FS-", "BitLocker"),
    (0, b"LUKS\xba\xbe", "LUKS"),
    (0, b"XFSB", "XFS"),
    (32, b"NXSB", "APFS"),
    (54, b"FAT12   ", "FAT12"),
    (54, b"FAT16   ", "FAT16"),
    (82, b"FAT32   ", "FAT32"),
    (3, b"MSDOS5.0", "FAT (unspecified width)"),
]

def _guid_le(b):
    return str(uuid.UUID(bytes_le=b))

BOOTABLE_UNKNOWN = "Unknown (bootable)"

def _clean_label(text):
    if not text:
        return None
    text = text.replace("\x00", "").strip()
    if not text or text.upper() in ("NO NAME", "NONAME"):
        return None
    if any(ord(c) < 32 for c in text):
        return None
    return text

def _ntfs_label(source, offset):
    boot = source.read_at(offset, 512)
    if len(boot) < 512 or boot[3:7] != b"NTFS":
        return None
    bps = struct.unpack("<H", boot[0x0B:0x0D])[0]
    spc = boot[0x0D]
    if not bps or not spc:
        return None
    cluster = bps * spc
    mft_lcn = struct.unpack("<Q", boot[0x30:0x38])[0]
    raw = struct.unpack("<b", boot[0x40:0x41])[0]
    rec_size = raw * cluster if raw > 0 else 1 << -raw
    if not (0 < rec_size <= (1 << 20)):
        return None

    rec = source.read_at(offset + mft_lcn * cluster + 3 * rec_size, rec_size)
    if len(rec) < 56 or rec[:4] != b"FILE":
        return None

    rec = bytearray(rec)
    usa_off, usa_count = struct.unpack("<HH", rec[4:8])
    if usa_off and usa_count:
        usa = rec[usa_off:usa_off + usa_count * 2]
        for i in range(1, usa_count):
            end = i * bps
            if end > len(rec) or (i * 2 + 2) > len(usa):
                break
            rec[end - 2:end] = usa[i * 2:i * 2 + 2]

    pos = struct.unpack("<H", rec[0x14:0x16])[0]
    while 0 < pos < len(rec) - 8:
        type_id, length = struct.unpack("<II", rec[pos:pos + 8])
        if type_id == 0xFFFFFFFF or length == 0:
            break
        if type_id == 0x60 and rec[pos + 8] == 0:
            clen, coff = struct.unpack("<IH", rec[pos + 0x10:pos + 0x16])
            body = bytes(rec[pos + coff:pos + coff + clen])
            return _clean_label(body.decode("utf-16-le", "replace"))
        pos += length
    return None

def _ext_label(source, offset):
    sb = source.read_at(offset + 1024, 256)
    if len(sb) < 136 or sb[56:58] != b"\x53\xEF":
        return None
    return _clean_label(sb[120:136].decode("utf-8", "replace"))

def _exfat_label(source, offset):
    boot = source.read_at(offset, 512)
    if len(boot) < 512 or boot[3:11] != b"EXFAT   ":
        return None
    heap_start = struct.unpack("<I", boot[0x58:0x5C])[0]
    root_cluster = struct.unpack("<I", boot[0x60:0x64])[0]
    bps_shift, spc_shift = boot[0x6C], boot[0x6D]
    if bps_shift > 12 or spc_shift > 25 or root_cluster < 2:
        return None
    bps = 1 << bps_shift
    cluster = bps << spc_shift
    root = offset + heap_start * bps + (root_cluster - 2) * cluster
    data = source.read_at(root, min(cluster, 1 << 16))
    for i in range(0, len(data) - 32, 32):
        e = data[i:i + 32]
        if e[0] == 0x00:
            break
        if e[0] == 0x83:
            n = min(e[1], 11)
            return _clean_label(e[2:2 + n * 2].decode("utf-16-le", "replace"))
        if e[0] == 0x03:
            return None
    return None

def _fat_label(source, offset):
    boot = source.read_at(offset, 512)
    if len(boot) < 512:
        return None
    try:
        from .ewf import OffsetReader
        from .fs.fat import FatFS
        size = max(0, getattr(source, "size", 0) - offset)
        return _clean_label(FatFS(OffsetReader(source, offset, size)).label)
    except Exception:       # not whole enough to open: what the boot has
        pass
    if boot[0x52:0x5A] == b"FAT32   ":
        return _clean_label(boot[0x47:0x52].decode("latin-1"))
    if boot[0x36:0x3B] in (b"FAT12", b"FAT16", b"FAT  "):
        return _clean_label(boot[0x2B:0x36].decode("latin-1"))
    return None

def _hfsplus_label(source, offset):
    from .ewf import OffsetReader
    from .fs import hfs, hfsplus
    size = max(0, getattr(source, "size", 0) - offset)
    region = OffsetReader(source, offset, size)
    if region.read_at(1024, 2) == hfs.SIG_HFS:
        fs = hfs.open_volume(region)        # HFS, or HFS+ in a wrapper
        return _clean_label(fs.label())
    return _clean_label(hfsplus.HfsPlus(region).volume_name())

def volume_label(source, offset, detected):
    if not detected:
        return None
    fs = detected.upper()
    try:
        if fs.startswith("NTFS"):
            return _ntfs_label(source, offset)
        if fs.startswith("EXT"):
            return _ext_label(source, offset)
        if fs == "XFS":
            return _clean_label(source.read_at(offset + 108, 12)
                                .decode("utf-8", "replace"))
        if fs == "BTRFS":
            return _clean_label(source.read_at(offset + 0x1012B, 256)
                                .split(b"\0")[0].decode("utf-8", "replace"))
        if fs == "ZFS":
            return _clean_label(_zfs(source, offset, max(
                0, getattr(source, "size", 0) - offset)).pool.name)
        if fs.startswith("UFS"):
            from .fs import ufs
            return _clean_label(ufs.find(source, offset)[0].label)
        if fs == "EROFS":
            from .fs import erofs
            return _clean_label(erofs.find(source, offset).label)
        if fs.startswith("EXFAT"):
            return _exfat_label(source, offset)
        if fs.startswith("FAT"):
            return _fat_label(source, offset)
        if fs.startswith("HFS"):
            return _hfsplus_label(source, offset)
        if fs == "UDF":
            from .ewf import OffsetReader
            from .fs import udf
            return _clean_label(udf.open_volume(OffsetReader(
                source, offset, max(0, getattr(source, "size", 0) - offset)
            )).label())
        if fs == "ISO 9660":
            from .ewf import OffsetReader
            from .fs import iso9660
            return _clean_label(iso9660.Iso9660(OffsetReader(
                source, offset, max(0, getattr(source, "size", 0) - offset)
            )).label())
    except Exception:
        return None
    return None

def _volume_note(source, offset, size, detected):
    """What to say of a volume with changes left in its journal or log, or
    with a part of it on another device."""
    if detected == "Btrfs":
        return _btrfs_note(source, offset, size)
    if detected == "ZFS":
        return _zfs_note(source, offset, size)
    if detected == "XFS":
        return _xfs_note(source, offset, size)
    if detected == "NTFS":
        return _ntfs_note(source, offset, size)
    if (detected or "").startswith("UFS"):
        return _ufs_note(source, offset, size, detected)
    if detected in ("HFS+", "HFSX"):
        return _hfsplus_note(source, offset, size, detected)
    if detected == "UDF":
        from .ewf import OffsetReader
        from .fs import udf
        try:
            return " ".join(udf.open_volume(
                OffsetReader(source, offset, size)).findings) or None
        except (ValueError, struct.error) as exc:
            return str(exc)
    if detected == "ISO 9660":
        from .ewf import OffsetReader
        from .fs import iso9660
        return " ".join(iso9660.Iso9660(
            OffsetReader(source, offset, size)).findings) or None
    if not (detected or "").startswith("ext"):
        return None
    sb = source.read_at(offset + 1024, 100)
    if len(sb) < 100 or not struct.unpack("<I", sb[96:100])[0] & 0x04:
        return None
    text = "This %s volume was not unmounted cleanly" % detected
    from .ewf import OffsetReader
    from .fs.ext4 import Ext4FS
    try:
        fs = Ext4FS(OffsetReader(source, offset, size))
        replayed = fs.replayed
        unsound = fs.journal.unsound(fs.overlay.blocks) if fs.overlay else 0
    except (ValueError, OSError, struct.error):
        replayed = None
    if replayed is None:
        return (text + ": its last changes are in a journal that Strata "
                "could not read. The volume is shown as it is on disk, "
                "without them, so recent files, renames and deletions can "
                "be missing here that Linux would show once it mounts the "
                "volume.")
    if not replayed["blocks"]:
        return text + ", but its journal has no change waiting."
    text += (": its last changes are in the journal and were never written "
             "to their places. Strata shows the volume with them in place, "
             "%s: %d blocks from %d "
             "transactions. This is done in memory. The raw bytes of the "
             "volume, and tools that do not replay the journal, show it "
             "without them." % (
                 "as far as they are sound" if unsound else
                 "as Linux would once it mounts it",
                 replayed["blocks"] - unsound, replayed["transactions"]))
    if unsound:
        text += (" The newest copy of %d more blocks fails its checksum and "
                 "was not used. They are shown as they were before it, so "
                 "files can be older here than their folders say, or damaged. "
                 "Linux refuses to mount such a volume until it is repaired."
                 % unsound)
    if replayed.get("fast_commits"):
        text += (" It also has fast commits, which Strata does not replay, "
                 "so the very last changes can be missing.")
    return text

MISSING = (" The volume is shown as it is on disk, so recent files, renames "
           "and deletions can be missing here that Linux would show once it "
           "mounts the volume.")

def _xfs_note(source, offset, size):
    from .ewf import OffsetReader
    from .fs.xfs import XfsFS
    try:
        fs = XfsFS(OffsetReader(source, offset, size))
    except (ValueError, OSError, struct.error):
        return None
    if fs.clean() is not False:
        return None
    text = "This XFS volume was not unmounted cleanly"
    did = fs.replayed
    if did is None:
        return (text + ": its last changes are in a log that Strata could "
                "not read." + MISSING)
    if not did["sectors"] and not did["damaged"]:
        return text + ", but its log has no change waiting."
    text += (": its last changes are in the log and were never written to "
             "their places. Strata has replayed the log in memory (%d "
             "transactions, %d sectors), as Linux does when it mounts the "
             "volume. The evidence is not changed, and the raw bytes are "
             "shown without them." % (did["transactions"], did["sectors"]))
    if did["damaged"]:
        text += (" Part of the log is damaged and was not used, so some "
                 "changes can be missing.")
    return text

def _ntfs_note(source, offset, size):
    from . import logfile
    from .ewf import OffsetReader
    from .fs.ntfs import open_fs
    try:
        fs = open_fs(OffsetReader(source, offset, size))
        closed, did = logfile.closed(fs), fs.replayed
    except (ValueError, OSError, struct.error, AttributeError):
        return None
    if closed is None:
        return ("The log of this NTFS volume ($LogFile) cannot be read, so it "
                "cannot be told whether the volume was closed cleanly. If it "
                "was not, its last changes can be missing here.")
    if closed:
        return None
    text = ("This NTFS volume was not closed cleanly: its log ($LogFile) says "
            "that it was still in use. That is so after a power cut or a "
            "crash, when the image was made while the system was running, and "
            "when Windows was hibernated or shut down with Fast Startup. ")
    if did is None or did["unusable"]:
        return (text + "Its last changes can be only in the log, which Strata "
                "could not use%s." % (" (%s)" % did["unusable"] if did else "")
                + MISSING.replace("Linux", "Windows"))
    if did["changes"] or did["undone"]:
        undone = "; unfinished ones undone: %d" % did["undone"] \
            if did["undone"] else ""
        text += ("Strata has replayed the log in memory (changes made: %s%s), "
                 "as Windows does when it next mounts the volume. The "
                 "evidence is not changed, and the raw bytes are shown "
                 "without them." % (format(did["changes"], ","), undone))
    else:
        text += "No change in the log is missing from its place on the disk."
    if did["refused"]:
        text += (" Changes in the log that did not fit what is on the disk "
                 "were left out (%d places)." % did["refused"])
    if did["cut"]:
        text += (" Part of the end of the log could not be read, so the very "
                 "last changes can be missing.")
    if did["newer"]:
        text += (" Some of the volume was written after the end of the log, "
                 "as when a disk in use is imaged, so parts of it can be of "
                 "different moments.")
    if did["blank"]:
        text += (" The content of some small files (%d) is not in the log and "
                 "reads as zeros." % did["blank"])
    return text

def _hfsplus_note(source, offset, size, detected):
    from .ewf import OffsetReader
    from .fs import hfs, hfsplus
    region = OffsetReader(source, offset, size)
    try:
        fs = hfs.open_volume(region) \
            if region.read_at(1024, 2) == hfs.SIG_HFS \
            else hfsplus.HfsPlus(region)
        did, clean = fs.replayed, fs.attributes & 1 << 8
    except (ValueError, OSError, struct.error, AttributeError):
        return None
    text = "This %s volume was not unmounted cleanly" % detected
    missing = MISSING.replace("Linux", "macOS")
    if did is None:
        if clean:
            return None
        if fs.journal_place()[1]:
            return text + ", but its journal has no change waiting."
        return (text + ", and it has no journal that Strata can read, so its "
                "folders and the map of its free space can disagree.")
    if did["other"]:
        return ("The journal of this %s volume has changes that were never "
                "written to their places, but a system other than macOS has "
                "used the volume since. macOS would throw them away, so "
                "Strata shows the volume without them." % detected)
    if not did["blocks"]:
        return (text + ": its last changes are in a journal that Strata "
                "could not read." + missing)
    text += (": its last changes are in the journal and were never written "
             "to their places. Strata has replayed the journal in memory (%d "
             "transactions, %d sectors), as macOS does when it mounts the "
             "volume. The evidence is not changed, and the raw bytes are "
             "shown without them." % (did["transactions"], did["blocks"]))
    if did["damaged"]:
        text += (" Part of the journal is damaged and was not used, so some "
                 "changes can be missing.")
    return text

def _ufs_note(source, offset, size, detected):
    from .ewf import OffsetReader
    from .fs import ufs
    sb = ufs.find(source, offset)[0]
    try:
        did = ufs.UfsFS(OffsetReader(source, offset, size)).replayed
    except (ValueError, OSError, struct.error):
        did = None
    if did and did["damaged"]:
        return ("This %s volume was not unmounted cleanly: its last changes "
                "are in a journal that Strata could not read." % detected
                + MISSING.replace("Linux", "NetBSD"))
    if did:
        return ("This %s volume was not unmounted cleanly: its last changes "
                "are in the journal and were never written to their places. "
                "Strata has replayed the journal in memory (%d records, %d "
                "sectors), as NetBSD does when it mounts the volume. The "
                "evidence is not changed, and the raw bytes are shown "
                "without them." % (detected, did["records"], did["blocks"]))
    if sb.is_clean & 1:
        return None
    text = ("This %s volume was not unmounted cleanly. It is shown as it is "
            "on disk, before the check that its own system would make."
            % detected)
    if sb.flags & ufs.F_GJOURNAL:
        text += (" Its last changes can be in a journal (gjournal), which "
                 "Strata does not read, so recent files, renames and "
                 "deletions can be missing here.")
    return text

def _btrfs_note(source, offset, size):
    sb = source.read_at(offset + 0x10000, 4096)
    if len(sb) < 4096:
        return None
    said = []
    devices, = struct.unpack_from("<Q", sb, 136)
    if devices > 1:
        said.append("This Btrfs volume is spread over %d devices, and this is "
                    "one of them. Files with a part that only another has "
                    "cannot be read, and some can be missing from the "
                    "folders. With the images of all of them, open "
                    "them as a Btrfs volume in Assemble RAID set." % devices)
    log = _btrfs_log_note(source, offset, size)
    if log:
        said.append(log)
    return " ".join(said) or None

def _btrfs_log_note(source, offset, size):
    """What to say of changes that are only in the volume's log."""
    from .ewf import OffsetReader
    from .fs.btrfs import BtrfsFS
    if not struct.unpack("<Q", source.read_at(offset + 0x10000 + 96, 8))[0]:
        return None
    try:
        did = BtrfsFS(source if not offset and hasattr(source, "devices")
                      else OffsetReader(source, offset, size)).replayed
    except (ValueError, OSError, struct.error):
        did = None
    text = "This Btrfs volume was not unmounted cleanly"
    if did is None:
        return (text + ": files saved just before are in a log that Strata "
                "could not read." + MISSING)
    return (text + ": files saved just before are in its log. Strata has "
            "replayed the log in memory (%d items), as Linux does when it "
            "mounts the volume. The evidence is not changed." % did["items"])

def _zfs(source, offset, size):
    from .ewf import OffsetReader
    from .fs.zfs import ZfsFS
    return ZfsFS(OffsetReader(source, offset, size))

def _zfs_note(source, offset, size):
    try:
        fs = _zfs(source, offset, size)
        waiting, replayed = fs.waiting(), fs.replayed()
    except (ValueError, OSError, struct.error) as exc:
        return str(exc) if isinstance(exc, ValueError) else None
    pool, said = fs.pool, []
    if pool.disks:
        said += pool.disks.findings
    elif pool.vdevs > 1:
        said.append("This ZFS pool is spread over %d devices or groups of "
                    "them, and this is one of them. Files with a part on "
                    "another cannot be read. Open all of them together, as a "
                    "ZFS pool in Assemble RAID set." % pool.vdevs)
    if pool.txg != pool.newest:
        said.append("The newest state of this ZFS pool cannot be read. It is "
                    "shown as it was a little earlier.")
    if replayed:
        said.append("This ZFS pool was in use when it was last written: what "
                    "was done just before is only in its log. Strata has "
                    "replayed the log in memory (%d item%s), as Linux does "
                    "when it imports the pool. The evidence is not changed."
                    % (sum(replayed.values()),
                       "" if sum(replayed.values()) == 1 else "s"))
    skipped = fs.skipped()
    if skipped:
        rows = ["%d in %s" % (n, name) for name, n in skipped.items()]
        more = len(rows) - 5
        said.append("Some records in this ZFS pool's log could not be applied "
                    "and were skipped: %s%s. That can be harmless, such as a "
                    "write to a file that was deleted soon after, but it can "
                    "also mean that something done just before the pool "
                    "stopped is not shown."
                    % (", ".join(rows[:5]), " and in %d more datasets" % more
                       if more > 0 else ""))
    if waiting:
        said.append("This ZFS pool was in use when it was last written, and "
                    "not all that is in the log of %s could be replayed, "
                    "because it is locked or damaged."
                    % ", ".join(waiting[:5]) + MISSING)
    away = fs.away()
    if away:
        said.append("The log of %s is on a device that is not here. What was "
                    "done just before the pool stopped can be missing, and "
                    "a file deleted then would still be listed."
                    % ", ".join(away[:5]))
    if pool.features[1]:
        said.append("This ZFS pool uses features Strata does not know (%s), "
                    "so some of it may not be read."
                    % ", ".join(pool.features[1]))
    return " ".join(said) or None

def identify_fs(source, offset):
    got = probe_vbr(source, offset)
    return None if got == BOOTABLE_UNKNOWN else got

def probe_vbr(source, offset):
    d = source.read_at(offset, 512)
    if len(d) < 512:
        return None
    from . import bitlocker, lvm
    from .fs import erofs, iso9660, udf, ufs, zfs
    if zfs.on_top(source, offset):
        return "ZFS"
    # A BitLocker To Go drive starts as a plain FAT volume, which holds only
    # Windows' reader for it.
    if bitlocker.is_to_go(d):
        return "BitLocker"
    for at, sig, name in VBR_SIGS:
        if d[at:at + len(sig)] == sig:
            return name
    # Core Storage physical volume (FileVault 2 before APFS, Fusion Drive):
    # "CS" at 88, version 1, block type 0x10.
    if d[88:90] == b"CS" and d[8:12] == b"\x01\x00\x10\x00":
        return "Core Storage"
    # Before ext, whose mark can be in this one's random identifier.
    if erofs.detect(source, offset):
        return "EROFS"
    if d[0x438:0x43A] == b"\x53\xEF" or source.read_at(offset + 1024 + 56, 2) == b"\x53\xEF":
        sb = source.read_at(offset + 1024, 1024)
        if len(sb) >= 100:
            incompat = struct.unpack("<I", sb[96:100])[0]
            compat = struct.unpack("<I", sb[92:96])[0]
            if incompat & 0x40:
                return "ext4"
            return "ext3" if compat & 0x04 else "ext2"
        return "ext2/3/4"
    if source.read_at(offset + 32, 4) == b"NXSB":
        return "APFS"
    hfs = source.read_at(offset + 1024, 2)
    if hfs == b"H+":
        return "HFS+"
    if hfs == b"HX":
        return "HFSX"
    if hfs == b"BD":
        from .ewf import OffsetReader
        from .fs import hfs as hfs_mod
        size = max(0, getattr(source, "size", 0) - offset)
        got = hfs_mod.detect(OffsetReader(source, offset, size))
        if got:
            return got
    if lvm.label_at(source, offset) is not None:
        return "LVM2"
    # Last, as its mark is 64 KB in and can outlive a later format.
    if source.read_at(offset + 0x10040, 8) == b"_BHRfS_M":
        return "Btrfs"
    if zfs.detect(source, offset):
        return "ZFS"
    kind = ufs.detect(source, offset)
    if kind:
        return kind
    if udf.detect(source, offset):
        return "UDF"
    if iso9660.detect(source, offset):
        return "ISO 9660"
    if d[510:512] == b"\x55\xAA":
        return BOOTABLE_UNKNOWN
    return None

def _iso_and_table(source, ss, parts, findings):
    """The entry for the ISO 9660 volume of a whole image that has a partition
    table as well, or None.

    Discs made to start from a USB stick have both. A stick that held such an
    image and was partitioned again has the disc's first sectors left, in
    front of its first partition, and no more of it than chance."""
    from .fs import iso9660, udf
    if not iso9660.detect(source) or any(p["offset"] == 0 for p in parts):
        return None
    fs = iso9660.Iso9660(source)
    first = min(p["offset"] for p in parts)
    here = [p for p in parts if p.get("detected")
            and p["offset"] < fs.primary.blocks * fs.primary.block]
    if first >= 1 << 20 and here and not all(
            p["detected"].startswith("FAT") for p in here):
        findings.append(
            "The start of an ISO 9660 disc image%s is left in front of the "
            "first partition, from an earlier use of this disk. Its files are "
            "not listed, since the partitions have been written over them."
            % (' ("%s")' % fs.label() if fs.label() else ""))
        return None
    size = min(source.size, fs.primary.blocks * fs.primary.block)
    findings.append(
        "A disc image's filesystem (ISO 9660) lies in front of the first "
        "partition, most likely from an earlier use of this disk. No "
        "partition lies over it, so it is listed too."
        if size <= first else
        "This is a disc image that has a partition table as well, so that it "
        "can be started from a USB stick. The disc's own filesystem (ISO "
        "9660) is listed first; the partitions lie inside it or after it.")
    for p in parts:
        if p.get("detected") == "ISO 9660" and p["label"] == fs.label() \
                and p["offset"] < 1 << 20:
            p["detected"] = None
            p["note"] = ("A second way into the disc's own filesystem, for "
                         "when it is started from a USB stick. Its files are "
                         "those of the disc, listed there.")
    kind = "UDF" if udf.detect(source) else "ISO 9660"
    return {"scheme": "-", "slot": "Disc", "type": kind,
            "detected": kind, "type_id": "-", "start_sector": 0,
            "sector_count": size // ss, "offset": 0, "size": size,
            "allocated": True, "label": fs.label(),
            "note": " ".join(fs.findings) or None}

def _short_fat_note(source, offset, available, detected):
    """A FAT volume whose boot sector declares more sectors than the space
    it has: read, but worth saying, since its last clusters are missing."""
    if not detected or not detected.startswith("FAT"):
        return None
    d = source.read_at(offset, 512)
    if len(d) < 512:
        return None
    bps = struct.unpack_from("<H", d, 11)[0]
    total = struct.unpack_from("<H", d, 19)[0] or \
        struct.unpack_from("<I", d, 32)[0]
    if bps not in (512, 1024, 2048, 4096) or not total:
        return None
    available = min(available, max(0, source.size - offset))
    if total * bps <= available:
        return None
    missing = -(-(total * bps - available) // bps)
    return ("The boot sector declares %d sectors but only %d are here: the "
            "last %d %s missing, so the volume was imaged or partitioned "
            "short. It is read; anything stored in the missing part is not "
            "in the evidence." % (total, available // bps, missing,
                                  "is" if missing == 1 else "are"))

def _absent_fs_note(source, part):
    try:
        head = source.read_at(part["offset"], 65536)
    except Exception:
        return None
    if not head:
        return None
    if not any(head):
        return ("The table declares %s but the region is entirely zeroed — "
                "wiped, or allocated and never written." % part["type"])
    swap = _swap_note(source, part, head)
    if swap:
        return swap
    ent = entropy_mod.of(head)
    if ent > 7.5:
        return ("The table declares %s but no filesystem is present and the "
                "content is statistically random (%.2f bits/byte). That is "
                "what encryption or a secure wipe looks like; it is not an "
                "unreadable filesystem." % (part["type"], ent))
    return ("The table declares %s but no recognised filesystem starts here. "
            "The declared type may be stale, or the volume header damaged."
            % part["type"])

def _swap_note(source, part, head):
    """What to say of Linux swap space, which has no files. Its mark is at
    the end of its first page, whose size is the computer's."""
    for page in (4096, 8192, 16384, 32768, 65536):
        mark = head[page - 10:page]
        if mark in (b"SWAPSPACE2", b"SWAP-SPACE", b"S1SUSPEND\0",
                    b"S2SUSPEND\0", b"ULSUSPEND\0", b"LINHIB0001"):
            if mark[:4] == b"SWAP":
                return ("Linux swap space: memory that Linux moved to the "
                        "disk. It holds no files, but its raw bytes can hold "
                        "pieces of what was in memory.")
            return ("Linux swap space with a memory image: the computer was "
                    "put into hibernation. It holds no files, but its raw "
                    "bytes can hold what was in memory.")
    return None


EXTENDED_TYPES = (0x05, 0x0F, 0x85)


def _ordinary_mbr(source):
    """True when sector 0 is an MBR listing partitions and none of them
    is the 0xEE entry of a GPT disk's protective MBR."""
    d = source.read_at(0, 512)
    if len(d) < 512 or d[510:512] != b"\x55\xAA":
        return False
    types = [d[446 + i * 16 + 4] for i in range(4)
             if any(d[446 + i * 16 + 8:446 + i * 16 + 16])]
    return bool(types) and 0xEE not in types and 0 not in types

def _gpt_or_mbr(source, ss, gpt):
    """Which table is the disk's, when it has a sound GPT and an MBR that
    lists partitions without the 0xEE entry a GPT disk's carries: the GPT's
    partitions (none if it is the MBR), and what to say.

    Windows and Linux go by the MBR then. Such a disk was once GPT and has
    been partitioned again since, by something that left the GPT behind."""
    mbr = parse_mbr(source, ss, [])[1]
    if {p["offset"] for p in mbr} <= {p["offset"] for p in gpt}:
        return gpt, None        # the same partitions, some listed twice
    listed = "; ".join("%s at 0x%X (%d bytes%s)" % (
        p["slot"], p["offset"], p["size"],
        ", " + p["detected"] if p.get("detected") else "")
        for p in [dict(p, detected=identify_fs(source, p["offset"]))
                  for p in gpt[:16]])
    here = [p for p in mbr if not p.get("container")
            and identify_fs(source, p["offset"])]
    if here or not any(identify_fs(source, p["offset"]) for p in gpt):
        return [], (
            "This disk has two partition tables that disagree: an ordinary "
            "MBR, without the entry a GPT disk's MBR carries, and a GPT. The "
            "MBR layout is shown, as Windows and Linux would use it. The GPT "
            "is left over from earlier use of the disk. It lists: %s."
            % listed)
    return gpt, (
        "This disk has two partition tables that disagree: a GPT, and an "
        "ordinary MBR, without the entry a GPT disk's MBR carries. Windows "
        "and Linux would use the MBR, but no filesystem starts where it "
        "says one does, and one does where the GPT says so. The GPT layout "
        "is shown. The MBR lists: %s." % "; ".join(
            "%s at 0x%X (%d bytes)" % (p["slot"], p["offset"], p["size"])
            for p in mbr))

MAX_LOGICAL = 128

def parse_mbr(source, sector_size=512, findings=None):
    d = source.read_at(0, 512)
    if len(d) < 512 or d[510:512] != b"\x55\xAA":
        return None, []
    if findings is None:
        findings = []
    parts = []
    protective = False
    for i in range(4):
        e = d[446 + i * 16: 446 + (i + 1) * 16]
        ptype = e[4]
        start = struct.unpack("<I", e[8:12])[0]
        count = struct.unpack("<I", e[12:16])[0]
        if ptype == 0xEE:
            protective = True
        if ptype == 0 or count == 0:
            continue
        if start * sector_size >= source.size or \
                (start + count) * sector_size > source.size * 2:
            continue
        part = {
            "scheme": "MBR", "index": i, "slot": "MBR %d" % (i + 1),
            "type_id": "0x%02X" % ptype,
            "type": MBR_TYPES.get(ptype, "Unknown (0x%02X)" % ptype),
            "bootable": bool(e[0] & 0x80),
            "start_sector": start, "sector_count": count,
            "offset": start * sector_size, "size": count * sector_size,
        }
        parts.append(part)
        if ptype in EXTENDED_TYPES:
            part["container"] = True
            parts.extend(_logical_partitions(source, sector_size, start,
                                             count, findings))
    return ("GPT protective" if protective else "MBR"), parts

# Apple Partition Map (Inside Macintosh: Devices, "SCSI Manager"): the disks
# of Macs before Intel, iPods, and Mac CDs. Block 0 is a driver descriptor
# ("ER", then the block size the map counts in); the map's entries ("PM")
# fill blocks 1 to N, one per block, N given by every entry. Each names its
# start and length in blocks, a name and a type ("Apple_HFS",
# "Apple_partition_map" for the map itself, "Apple_Free" for unused space,
# "Apple_Driver43" and the like for driver code). The Linux kernel and The
# Sleuth Kit read the map the same way.
APM_MAX_ENTRIES = 512
APM_FREE = "Apple_Free"
# Entries that are Apple's own structures, not volumes: labelled as such,
# though they are probed like any other in case one holds a filesystem.
APM_NOT_VOLUMES = ("Apple_partition_map", "Apple_Driver", "Apple_Patches",
                   "Apple_Void", "Apple_FWDriver")
APM_NOTES = {
    "Apple_partition_map": "The partition map itself, not a volume.",
    "Apple_Void": "An empty entry kept to pad the map, not a volume.",
}
APM_OTHER_NOTE = ("Apple driver or system code, not a volume (from its type "
                  "in the partition map).")


def _apm_text(raw):
    return raw.split(b"\x00", 1)[0].decode("mac_roman")


def parse_apm(source, findings=None, sector_size=512):
    """("APM", partitions) for a disk with an Apple Partition Map, or
    (None, []). Free-space entries are left out: the gaps they describe are
    shown as unpartitioned, as for the other schemes."""
    if findings is None:
        findings = []
    ddr = source.read_at(0, 512)
    if len(ddr) < 512:
        return None, []
    block = 512
    if ddr[:2] == b"ER":
        block = struct.unpack_from(">H", ddr, 2)[0]
        if block < 512 or block % 512 or block > 1 << 16:
            findings.append(
                "The driver descriptor gives a block size of %d bytes, "
                "which is not a usable one (a multiple of 512, up to 64 KiB); "
                "the partition map is read in 512-byte blocks." % block)
            block = 512
    first = source.read_at(block, 512)
    if len(first) < 512 or first[:2] != b"PM":
        return None, []
    if ddr[:2] != b"ER" and _apm_text(first[48:80]) != "Apple_partition_map":
        return None, []                 # "PM" alone is too weak a sign
    count = struct.unpack_from(">I", first, 4)[0]
    if not 1 <= count <= APM_MAX_ENTRIES:
        findings.append("The partition map says it has %d entries; only the "
                        "first is read." % count)
        count = 1
    parts = []
    for i in range(count):
        e = source.read_at((i + 1) * block, 512)
        if len(e) < 512 or e[:2] != b"PM":
            findings.append(
                "Partition map entry %d of %d is missing or damaged (no PM "
                "signature); the map is read up to it." % (i + 1, count))
            break
        if struct.unpack_from(">I", e, 4)[0] != count:
            findings.append(
                "Partition map entry %d gives a different entry count from "
                "the first; the first entry's count is used." % (i + 1))
        start, length = struct.unpack_from(">II", e, 8)
        ptype = _apm_text(e[48:80])
        if ptype == APM_FREE:
            continue
        if not length:
            findings.append(
                "Partition map entry %d (%s) has a length of zero; it holds "
                "nothing and is not listed." % (i + 1, ptype))
            continue
        if start * block >= source.size:
            findings.append(
                "Partition map entry %d (%s) starts past the end of the "
                "image; it is listed but cannot be read." % (i + 1, ptype))
        elif (start + length) * block > source.size:
            findings.append(
                "Partition map entry %d (%s) runs %d bytes past the end of "
                "the image: the image is cut short, or the entry is wrong."
                % (i + 1, ptype, (start + length) * block - source.size))
        status = struct.unpack_from(">I", e, 88)[0]
        parts.append({
            "scheme": "APM", "index": i, "slot": "APM %d" % (i + 1),
            "type_id": ptype, "type": ptype, "name": _apm_text(e[16:48]),
            "status": status, "map_block_size": block,
            "start_sector": start * block // sector_size,
            "sector_count": length * block // sector_size,
            "offset": start * block, "size": length * block,
        })
    spans = sorted((p["offset"], p["offset"] + p["size"], p["index"])
                   for p in parts)
    for (a0, a1, ai), (b0, b1, bi) in zip(spans, spans[1:]):
        if b0 < a1:
            findings.append(
                "Partition map entries %d and %d overlap by %d bytes."
                % (ai + 1, bi + 1, min(a1, b1) - b0))
    return ("APM" if parts else None), parts


def _logical_partitions(source, sector_size, ext_start, ext_count, findings):
    """The logical partitions in an extended partition: a chain of extended
    boot records, each describing a logical partition (relative to the
    EBR itself) and the next EBR (relative to the extended partition).  A
    record that holds more than one partition has every one listed."""
    out = []
    ext_end = ext_start + ext_count
    ebr = ext_start
    seen = set()
    while len(out) < MAX_LOGICAL:
        if ebr in seen:
            findings.append(
                "The chain of extended boot records loops back to LBA %d; "
                "the logical partitions before the loop are listed." % ebr)
            break
        seen.add(ebr)
        d = source.read_at(ebr * sector_size, 512)
        if len(d) < 512 or d[510:512] != b"\x55\xAA":
            findings.append(
                "The extended boot record at LBA %d has no boot signature, "
                "so no logical partition from there on is listed; the "
                "extended partition's space is still shown." % ebr)
            break
        # Each EBR normally holds one logical partition (slot 1) and a link
        # to the next EBR (slot 2), but Windows, Linux and TSK all accept a
        # partition or the link in any of its four slots.  Every non-link
        # entry is a logical partition; the first link entry is followed.
        link = None
        here = []
        overflow = False
        for slot in range(4):
            e = d[446 + slot * 16:462 + slot * 16]
            ptype = e[4]
            rel, count = struct.unpack("<II", e[8:16])
            if not ptype or not count:
                continue
            if ptype in EXTENDED_TYPES:
                if link is None:
                    link = (ptype, rel, count)
                continue
            here.append(slot)
            if len(out) >= MAX_LOGICAL:
                overflow = True
                continue
            start = ebr + rel
            if start < ext_start or start + count > ext_end:
                findings.append(
                    "A logical partition (type 0x%02X at LBA %d, %d sectors) "
                    "lies outside the extended partition at LBA %d-%d. It is "
                    "listed, but the chain describing it is damaged or was "
                    "edited." % (ptype, start, count, ext_start, ext_end - 1))
            if start * sector_size < source.size:
                out.append({
                    "scheme": "MBR", "index": 4 + len(out),
                    "slot": "MBR %d" % (5 + len(out)),
                    "logical_partition": True, "ebr_lba": ebr,
                    "type_id": "0x%02X" % ptype,
                    "type": MBR_TYPES.get(ptype, "Unknown (0x%02X)" % ptype),
                    "bootable": bool(e[0] & 0x80),
                    "start_sector": start, "sector_count": count,
                    "offset": start * sector_size,
                    "size": count * sector_size,
                })
        if len(here) > 1:
            findings.append(
                "The extended boot record at LBA %d describes %d logical "
                "partitions (entries %s); a standard record describes one. "
                "All of them are listed."
                % (ebr, len(here), ", ".join(str(i + 1) for i in here)))
        elif here and here[0] != 0:
            findings.append(
                "The extended boot record at LBA %d describes its logical "
                "partition in entry %d rather than the first; it is listed."
                % (ebr, here[0] + 1))
        if link is None:
            if overflow:
                findings.append(
                    "The extended partition describes more than %d logical "
                    "partitions; only the first %d are listed."
                    % (MAX_LOGICAL, MAX_LOGICAL))
            break
        ntype, nrel, ncount = link
        nxt = ext_start + nrel
        if not ext_start <= nxt < ext_end:
            findings.append(
                "The extended boot record at LBA %d links to LBA %d, outside "
                "its extended partition; the chain stops there." % (ebr, nxt))
            break
        ebr = nxt
    else:
        findings.append(
            "The extended partition describes more than %d logical "
            "partitions; only the first %d are listed."
            % (MAX_LOGICAL, MAX_LOGICAL))
    return out

def _gpt_header(source, lba, sector_size):
    findings = []
    hdr = source.read_at(lba * sector_size, 512)
    if len(hdr) < 92 or hdr[0:8] != b"EFI PART":
        return None, findings

    size, = struct.unpack_from("<I", hdr, 12)
    if not 92 <= size <= 512:
        findings.append("The GPT header at LBA %d declares a size of %d "
                        "bytes, which is outside the specification."
                        % (lba, size))
        return None, findings

    stored = struct.unpack_from("<I", hdr, 16)[0]
    check = bytearray(hdr[:size])
    check[16:20] = bytes(4)
    actual = binascii.crc32(bytes(check)) & 0xFFFFFFFF
    if stored != actual:
        findings.append(
            "The GPT header at LBA %d fails its own checksum (stored "
            "0x%08X, computed 0x%08X), so it has been altered or damaged."
            % (lba, stored, actual))
        return None, findings

    f = {
        "lba": lba,
        "this_lba": struct.unpack_from("<Q", hdr, 24)[0],
        "alt_lba": struct.unpack_from("<Q", hdr, 32)[0],
        "first_usable": struct.unpack_from("<Q", hdr, 40)[0],
        "last_usable": struct.unpack_from("<Q", hdr, 48)[0],
        "disk_guid": _guid_le(hdr[56:72]),
        "entry_lba": struct.unpack_from("<Q", hdr, 72)[0],
        "n_entries": struct.unpack_from("<I", hdr, 80)[0],
        "entry_size": struct.unpack_from("<I", hdr, 84)[0],
        "array_crc": struct.unpack_from("<I", hdr, 88)[0],
    }
    if f["n_entries"] > 512 or not 128 <= f["entry_size"] <= 1024:
        findings.append(
            "The GPT header at LBA %d describes %d entries of %d bytes, "
            "which is not a layout this reads."
            % (lba, f["n_entries"], f["entry_size"]))
        return None, findings
    return f, findings

def _gpt_entries(source, f, sector_size):
    findings = []
    span = f["n_entries"] * f["entry_size"]
    blob = source.read_at(f["entry_lba"] * sector_size, span)
    if len(blob) < span:
        findings.append(
            "The partition array at LBA %d runs past the end of the image; "
            "%d of %d bytes are present."
            % (f["entry_lba"], len(blob), span))
        return None, findings
    actual = binascii.crc32(blob) & 0xFFFFFFFF
    if actual != f["array_crc"]:
        findings.append(
            "The partition array referenced by the header at LBA %d fails "
            "its checksum (stored 0x%08X, computed 0x%08X). Entries read "
            "from it cannot be relied on: one altered byte changes a name, "
            "a type or an offset with nothing else to show for it."
            % (f["lba"], f["array_crc"], actual))
        return None, findings
    return blob, findings

def _gpt_partitions(blob, f, sector_size):
    parts = []
    for i in range(f["n_entries"]):
        e = blob[i * f["entry_size"]:(i + 1) * f["entry_size"]]
        if len(e) < 128 or not any(e[0:16]):
            continue
        tguid = _guid_le(e[0:16])
        first, last = struct.unpack("<QQ", e[32:48])
        name = e[56:128].decode("utf-16-le", "replace").split("\x00")[0]
        parts.append({
            "scheme": "GPT", "index": i, "slot": "GPT %d" % (i + 1),
            "type_id": tguid, "type": GPT_GUIDS.get(tguid, "Unknown GUID"),
            "name": name, "guid": _guid_le(e[16:32]),
            "start_sector": first, "sector_count": last - first + 1,
            "offset": first * sector_size,
            "size": (last - first + 1) * sector_size,
        })
    return parts

def parse_gpt(source, sector_size=512, backup_ok=True):
    """The GPT layout. With backup_ok False (the disk's MBR is an ordinary
    one, not the protective MBR a GPT disk carries) a GPT found only at
    the back of the disk is not used: it is left over from earlier use of
    the disk, and the MBR is its layout now."""
    findings = []
    used = None
    blob = None

    primary, notes = _gpt_header(source, 1, sector_size)
    findings.extend(notes)
    if primary is not None:
        blob, notes = _gpt_entries(source, primary, sector_size)
        findings.extend(notes)
        if blob is not None:
            used = primary

    if used is None:
        alt = primary["alt_lba"] if primary else (
            (getattr(source, "size", 0) // sector_size) - 1)
        if alt > 1:
            backup, notes = _gpt_header(source, alt, sector_size)
            findings.extend(notes)
            if backup is not None and not backup_ok and primary is None:
                return None, [], [
                    "A GPT header was found at the back of the disk (LBA "
                    "%d) but none at the front, and the MBR is an ordinary "
                    "one, not the protective MBR a GPT disk carries. The "
                    "GPT is left over from earlier use of the disk and is "
                    "not its layout; the MBR layout is shown." % alt]
            if backup is not None:
                blob, notes = _gpt_entries(source, backup, sector_size)
                findings.extend(notes)
                if blob is not None:
                    used = backup
                    findings.append(
                        "The primary GPT could not be used, so the layout "
                        "was recovered from the backup table at LBA %d. The "
                        "backup is as authoritative as the primary — a GPT "
                        "disk carries it for exactly this reason — but the "
                        "damage at the front of the disk is itself a "
                        "finding." % alt)

    if used is None or blob is None:
        if findings:
            findings.append(
                "Neither the primary nor the backup GPT could be read, so no "
                "partition layout was recovered from either.")
        return None, [], findings

    parts = _gpt_partitions(blob, used, sector_size)

    if used is primary:
        alt = primary["alt_lba"]
        if alt > 1:
            backup, _n = _gpt_header(source, alt, sector_size)
            if backup is None:
                findings.append(
                    "The primary GPT is sound but the backup table at LBA %d "
                    "is missing or damaged. The layout is reliable; the state "
                    "of the backup is not." % alt)
            elif backup["array_crc"] != primary["array_crc"]:
                findings.append(
                    "The primary and backup GPTs describe different partition "
                    "arrays. One was updated and the other was not, so the "
                    "layout changed after the copy that was left behind.")
    return "GPT", parts, findings

def gpt_usable(source, sector_size=512):
    """(first, last) byte offsets of the area a GPT says partitions may use
    (its usable LBA range, end exclusive), or None. Everything outside it is
    the table itself, front and back; it is not unpartitioned space."""
    size = getattr(source, "size", 0)
    primary, _notes = _gpt_header(source, 1, sector_size)
    alt = primary["alt_lba"] if primary else (size // sector_size) - 1
    for header in (primary, _gpt_header(source, alt, sector_size)[0]
                   if alt > 1 else None):
        if header and header["first_usable"] <= header["last_usable"]:
            lo = header["first_usable"] * sector_size
            hi = (header["last_usable"] + 1) * sector_size
            if lo < size:
                return lo, min(hi, size)
    return None


SECTOR = 512


class Layout(dict):
    """What scan returns: a plain dict to whoever shows it, which also knows
    how to read the volumes that are not one stretch of the image."""

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.regions = {}
        self.locked = {}        # {offset: the entry before it was unlocked}
        self.vaults = {}        # {offset: what reads it, now unlocked}
        self.over = {}          # {offset: the together.Joined it is in}
        self.plain = {}         # {offset: (entry, its bytes)}, disks of LVM
        #                         and Btrfs as they were before that was read
        self.aside = {}         # what together.take_out took out


def region(source, layout, part):
    """The bytes of a partition or logical volume, as they are stored."""
    from .ewf import OffsetReader
    return getattr(layout, "regions", {}).get(part["offset"]) or \
        OffsetReader(source, part["offset"], part["size"], part["slot"])


def placed_plainly(layout, part):
    """Whether a byte of a volume is in the image at where the volume starts
    plus its own offset."""
    p = _entry(layout, part)
    return not (p.get("pieces") or p.get("displaced"))


def _entry(layout, part):
    return next((p for p in layout["partitions"] if p["offset"] == part), {})


def _locate(layout, part, offset):
    """(where a byte of a volume is in the image, how many bytes follow it
    there), or None if that cannot be said. A byte that is stored nowhere has
    None for its place."""
    p = _entry(layout, part)
    left = max(1, (p.get("size") or 0) - offset)
    vault = getattr(layout, "vaults", {}).get(part)
    if vault is not None:
        # From the decrypted bytes to the encrypted ones.
        here = vault.place(offset)
        if here is None or here[0] is None:
            return here
        offset, left = here
    if not p.get("pieces"):
        return part + offset, left
    here = layout.regions[part].place(offset)
    if here is None or here[0] is None:
        return here
    at, left = here[0], min(left, here[1])
    over = getattr(layout, "over", {}).get(part)
    if over is not None or p.get("inside") is not None:
        here = _locate(layout, p["inside"], at) if over is None \
            else over.place(at)
        if here is None:
            return None
        at, left = here[0], min(left, here[1])
    return at, left


def place(layout, part, offset):
    """Where a byte of a volume is in the image, or None if it is not there,
    or that cannot be said."""
    if placed_plainly(layout, part):
        return part + offset
    here = _locate(layout, part, offset)
    return here[0] if here else None


def place_runs(layout, part, runs):
    """`runs`, each with where it is in the image ("absolute"), split where
    the volume goes on elsewhere. A run whose place cannot be said has
    none."""
    if placed_plainly(layout, part):
        return [dict(r, absolute=r["offset"] + part)
                if r.get("offset") is not None else r for r in runs]
    out = []
    for r in runs:
        at, left = r.get("offset"), r.get("length")
        if at is None or not left or len(out) > MAX_RUNS:
            out.append(dict(r, unplaced=True) if at is not None else r)
            continue
        while left > 0:
            here = _locate(layout, part, at) if len(out) <= MAX_RUNS else None
            if here is None:                # past the end, or too many
                out.append(dict(r, offset=at, length=left, unplaced=True))
                break
            n = min(left, here[1])
            run = dict(r, offset=at, length=n, absolute=here[0])
            if here[0] is None:             # never written, so nowhere
                run["unplaced"] = True
            out.append(run)
            at, left = at + n, left - n
    return out


def unlocked(layout, part, vault):
    """Note that a volume is now read through `vault`. One that keeps its
    bytes elsewhere than they are read at says where, with place()."""
    if hasattr(vault, "place") and _entry(layout, part):
        layout.vaults[part] = vault
        _entry(layout, part)["displaced"] = True


def note_inside(layout, part, source):
    """Add to an unlocked volume's note what there is to say of the file
    system inside, which could not be seen before."""
    entry = _entry(layout, part)
    if not entry or "outer_note" in entry:
        return
    detected = identify_fs(source, 0)
    if detected == entry.get("detected"):
        return
    said = _volume_note(source, 0, source.size, detected)
    if said:
        entry["outer_note"] = entry.get("note")
        entry["note"] = " ".join(n for n in (entry.get("note"), said) if n)


def changed(layout, part):
    """Whether unlocking `part` changed what is listed."""
    entry = _entry(layout, part) or {}
    return bool(holds(layout, part) or entry.get("displaced") or
                "outer_note" in entry)


def holds(layout, part):
    """What is listed of the inside of the unlocked volume `part`."""
    return [p for p in layout["partitions"] if p.get("inside") == part or
            part in (p.get("across") or ())]


def locked(layout, part):
    layout.vaults.pop(part, None)
    entry = _entry(layout, part)
    entry.pop("displaced", None)
    if "outer_note" in entry:
        entry["note"] = entry.pop("outer_note")
        if entry["note"] is None:
            del entry["note"]


MAX_RUNS = 20000


def scan(source, places=None):
    """The volumes of an image, those inside Linux RAID mirrors and LVM
    included. `places` is what leftover.search() found, once it was run."""
    if getattr(source, "joined", None):
        return _joined(source, places)
    disc = _raw_sectors(source)
    if disc is not None:
        return disc
    layout = Layout(_scan(source))
    if not getattr(source, "memory", False):
        open_ldm(source, layout)
        open_md(source, layout)
        open_super(source, layout)
        open_lost(source, layout)
        open_leftover(source, layout, places)
        open_md(source, layout, lost=True)
        open_apfs(source, layout)
        open_lvm(source, layout)
        open_btrfs(source, layout)
        say_controller(source, layout)
    return layout


def say_controller(source, layout):
    """Say that a disk is from a hardware RAID or a Storage Spaces pool."""
    from . import ctrlraid
    said = ctrlraid.note(source)
    if said:
        layout.setdefault("findings", []).append(said)
    for p in layout["partitions"]:
        if p.get("type") == "Windows Storage Spaces" and \
                not p.get("detected"):
            p["detected"] = "Storage Spaces"
            p["note"] = " ".join(n for n in (p.get("note"), (
                "This disk is part of a Windows Storage Spaces pool. Strata "
                "does not read what the pool holds: the volumes on it are "
                "opened by a Windows computer with all disks of the pool."))
                if n)


def unclaimed(layout):
    """[(start, end)] of the space that no partition covers, and of a disk on
    which nothing is recognised."""
    out = []
    for p in layout["partitions"]:
        if p["slot"] == "Whole image" and not p.get("detected") \
                and not p.get("container") \
                or p.get("allocated") is False and p["slot"].split(
                    ": ")[-1] == "Gap" and not p.get("md") \
                and not p.get("ldm"):
            out.append((p["offset"], p["offset"] + p["size"]))
    return out


def grow(layout, now):
    """Take from `now`, a later scan of the same image, the volumes that
    `layout` does not have. What was unlocked in it since stays so."""
    was = {p["offset"]: p for p in layout["partitions"]
           if p.get("allocated") is not False}
    out, new = [], 0
    for p in now["partitions"]:
        old = was.pop(p["offset"], None) \
            if p.get("allocated") is not False else None
        if old is not None and (old.get("detected") or not p.get("detected")):
            out.append(old)
            continue
        out.append(p)
        if p.get("allocated") is not False:
            new += 1
            if p["offset"] in now.regions:
                layout.regions[p["offset"]] = now.regions[p["offset"]]
    for p in was.values():              # found inside an unlocked volume
        if p["slot"] != "Whole image":
            at = next((i + 1 for i, q in enumerate(out)
                       if q["offset"] == p.get("inside")), len(out))
            out.insert(at, p)
    layout["partitions"] = out
    layout["findings"] = list(now.get("findings") or []) + [
        f for f in layout.get("findings") or []
        if f not in (now.get("findings") or [])
        and "no partition table entry covers" not in f]
    return new


def _joined(source, places=None):
    """The layout of several disks read as one image: each disk's own, one
    after another, and the volumes of LVM or of Windows dynamic disks over
    all of them, or a Btrfs volume that they share."""
    ss = getattr(source, "bytes_per_sector", 512) or 512
    layout = Layout({"scheme": "Several disks", "partitions": [],
                     "findings": []})
    for n, (base, image, name) in enumerate(source.joined, 1):
        one = Layout(_scan(image))
        open_md(image, one)
        open_leftover(image, one, None if places is None else [
            at - base for at in places])
        layout["findings"] += ["Disk %d (%s): %s" % (n, name, f)
                               for f in one.get("findings") or []]
        for p in one["partitions"]:
            whole = p["slot"] == "Whole image"
            p.update(slot="Disk %d" % n if whole else
                     "Disk %d: %s" % (n, p["slot"]),
                     offset=p["offset"] + base,
                     start_sector=(p["offset"] + base) // ss,
                     sector_count=p["size"] // ss)
            layout["partitions"].append(p)
    open_ldm(source, layout)
    open_lvm(source, layout)
    open_btrfs(source, layout)
    return layout


def _raw_sectors(source):
    """The layout of a disc image that keeps whole sectors, or None."""
    from . import cdsectors
    if getattr(source, "memory", False) or getattr(source, "logical", False):
        return None
    t = cdsectors.disc(source)
    if t is None:
        return None
    ss = getattr(source, "bytes_per_sector", 512) or 512
    detected = identify_fs(t, 0)
    notes = ["Each sector is kept whole, in %d bytes, of which %d are its "
             "data. The volume is read from those, and places in the image "
             "are given sector by sector." % (t.width, cdsectors.DATA)]
    if any(mode == 2 for _here, _n, _at, mode in t.tracks):
        notes.append("Sectors that hold video or sound in this kind of track "
                     "have more data than that; it can be seen only in the "
                     "whole image.")
    if t.tracks[0][2] == 0 and (t.first or t.tracks[0][0]) > 0:
        notes.append("The image starts at sector %d of the disc, not at its "
                     "beginning." % (t.first or t.tracks[0][0]))
    if len(t.tracks) > 1:
        notes.append("The disc has %d data tracks, read as the one disc they "
                     "are, each at the place its sectors name."
                     % len(t.tracks))
    notes += [_volume_note(t, 0, t.size, detected)]
    parts, at = [], 0
    ends = [(first, first + count) for _here, count, first, _mode in t.tracks]
    for n, (lo, hi) in enumerate(ends + [(source.size // t.width,) * 2]):
        if lo > at:
            parts.append({
                "scheme": "-", "slot": "Rest", "type": "Sound, or not a data "
                "track", "detected": None, "type_id": "-", "label": None,
                "start_sector": at * t.width // ss,
                "sector_count": (lo - at) * t.width // ss,
                "offset": at * t.width, "size": (lo - at) * t.width,
                "allocated": False})
        if n == 0:
            parts.append({
                "scheme": "-", "slot": "Data", "type": "Data track (mode %d)"
                % t.tracks[0][3] if len(t.tracks) == 1 else "Data tracks",
                "detected": detected, "type_id": "-",
                "label": volume_label(t, 0, detected),
                "start_sector": lo * t.width // ss,
                "sector_count": t.count * cdsectors.DATA // ss,
                "offset": lo * t.width, "size": t.size,
                "allocated": True, "pieces": t.count,
                "note": " ".join(x for x in notes if x)})
        at = max(at, hi)
    layout = Layout({"scheme": "Disc, whole sectors", "findings": [],
                     "partitions": parts})
    layout.regions[ends[0][0] * t.width] = t
    return layout


def partitions(source):
    """What the partition table lists, without what is found inside."""
    return _scan(source)["partitions"]


def _size_said(source, offset, detected):
    """How large the volume that starts here says it is, or 0."""
    from . import lvm
    head = source.read_at(offset, 4096).ljust(4096, b"\0")
    if detected == "LVM2":
        at = lvm.label_at(source, offset)
        label = b"" if at is None else source.read_at(at, 512)
        start = struct.unpack_from("<I", label, 20)[0] \
            if len(label) == 512 else 512
        return struct.unpack_from("<Q", label, start + 32)[0] \
            if start <= 472 else 0
    if detected.startswith("ext"):
        blocks, = struct.unpack_from("<I", head, 1024 + 4)
        shift, = struct.unpack_from("<I", head, 1024 + 24)
        if struct.unpack_from("<I", head, 1024 + 96)[0] & 0x80:
            blocks |= struct.unpack_from("<I", head, 1024 + 0x150)[0] << 32
        return blocks << 10 + shift if shift <= 6 else 0
    if detected == "XFS":
        size, blocks = struct.unpack_from(">IQ", head, 4)
        return size * blocks
    return 0


def open_md(source, layout, lost=False):
    """Say which partitions are members of a Linux RAID set, and list what a
    member of a mirror holds, which is all of the set, after it. `lost`: only
    of the volumes no partition table entry covers."""
    from . import mdraid
    ss = getattr(source, "bytes_per_sector", 512) or 512
    used = {p["offset"] for p in layout["partitions"]}
    out = []
    for p in layout["partitions"]:
        out.append(p)
        m = None
        if p.get("allocated") is not False and not p.get("container") \
                and bool(p.get("lost")) == lost:
            m = mdraid.superblock(source, p["offset"], p["size"])
        if m is None:
            continue
        found = p.get("detected")
        whole = m.level == 1 or m.devices == 1
        if found and not whole and not m.offset and \
                _size_said(source, p["offset"], found) > p["size"]:
            # The start of the set's data, which begins on this disk.
            found, p["label"] = None, None
        if isinstance(m.role, int):
            note = "Member %d of a Linux %s." % (m.role + 1, m.describe())
        else:
            note = ("A %s disk of a Linux %s; it holds none of the set's data "
                    "now." % (m.role, m.describe()))
        if m.reshaping:
            note += " The set was being given another shape."
        if m.recovered is not None and m.recovered < m.length:
            note += (" It was still being rebuilt: only its first %d bytes "
                     "are up to date." % m.recovered)
        start = p["offset"] + m.offset
        if whole and m.offset and m.length and isinstance(m.role, int) \
                and start not in used:
            title = m.name or "md-" + m.uuid[:8]
            detected = identify_fs(source, start)
            notes = ["What the RAID set %s holds, as this disk has it. The "
                     "other disks of the mirror can be older or newer."
                     % title] if m.devices > 1 else [
                         "What the RAID set %s, of one disk, holds." % title]
            notes += [_short_fat_note(source, start, m.length, detected),
                      _volume_note(source, start, m.length, detected)]
            if not detected:
                notes.append("No filesystem Strata knows starts here.")
            rows = [(p["offset"], start), (start, start + m.length),
                    (start + m.length, p["offset"] + p["size"])]
            for a, b in rows:
                if b <= a:
                    continue
                entry = {"scheme": "-", "slot": "Gap", "type_id": "-",
                         "type": "RAID records and reserved space",
                         "name": None, "label": None, "detected": None,
                         "allocated": False, "note": None}
                if a == p["offset"]:
                    a += ss             # where the member itself starts
                if a == start:
                    entry.update({
                        "scheme": "Linux RAID", "slot": title, "name": title,
                        "type": "RAID volume", "detected": detected,
                        "label": volume_label(source, start, detected),
                        "allocated": True,
                        "note": " ".join(n for n in notes if n)})
                entry.update({"offset": a, "size": b - a, "md": True,
                              "start_sector": a // ss,
                              "sector_count": (b - a) // ss})
                used.add(a)
                out.append(entry)
            note += " What it holds is listed after it."
            if not found:
                p["container"] = True
        elif not whole:
            note += (" Only a part of each file is on it. Assemble the set "
                     "from its disks to read it.")
        if not found:
            p["detected"] = "Linux RAID"
        elif m.offset:
            layout.setdefault("findings", []).append(
                "%s holds %s and the records of a Linux RAID set. One of them "
                "is left over from earlier use." % (p["slot"], found))
        p["note"] = " ".join(n for n in (p.get("note"), note) if n)
    layout["partitions"] = out


def open_super(source, layout):
    """List the logical partitions of an Android "super" partition after it.
    """
    from . import androidsuper, lvm
    ss = getattr(source, "bytes_per_sector", 512) or 512
    rows = layout["partitions"]
    used = {p["offset"] for p in rows}
    out = []
    for p in rows:
        out.append(p)
        if p.get("allocated") is False or p.get("container") or \
                p.get("detected") or p.get("scheme") in ("LVM", "Linux RAID"):
            continue
        got = androidsuper.read(source, p["offset"])
        if got is None:
            continue
        end = p["offset"] + p["size"]
        notes = ["An Android super partition. The partitions it holds are "
                 "listed after it."] + got.findings
        added, covered, seen, more = [], [], {}, []

        def home(name, index):
            """(start, end) of the partition a part is in. On phones that got
            this with an update, older partitions serve as further room."""
            if index == 0 or name == p.get("name"):
                return p["offset"], end
            return next(((q["offset"], q["offset"] + q["size"]) for q in rows
                         if q.get("name") == name
                         and q.get("allocated") is not False), None)

        for slot in got.slots:
            for part in slot.partitions:
                if not part.size:
                    continue
                where = "slot %s" % androidsuper.letter(slot.number)
                pieces, at, why = [], 0, None
                for sectors, device, first in part.extents:
                    length, start = sectors * androidsuper.SECTOR, None
                    if device is not None:
                        name = slot.devices[device][0]
                        room = home(name, device)
                        if room is None:
                            why = ("a part of it is in the partition %s, "
                                   "which is not here" % name)
                            break
                        start = room[0] + first * androidsuper.SECTOR
                        if start + length > room[1]:
                            why = "it goes on past the end of %s" % (
                                name or "the partition")
                            break
                    if length:
                        pieces.append((at, start, length))
                    at += length
                if why:
                    more.append("%s (%s) is not listed: %s." % (
                        part.name, where, why))
                    continue
                key = tuple(pieces)
                if key in seen:
                    if part.name not in seen[key]["names"]:
                        seen[key]["names"].append(part.name)
                    continue
                spans = [(b, b + n) for _a, b, n in pieces if b is not None]
                if not spans:
                    continue
                reader = lvm.PieceReader(source, pieces, part.name)
                detected = identify_fs(reader, 0)
                said = []
                if len(pieces) > 1:
                    said.append(_pieces_note(pieces, None))
                if any(a < hi and b > lo for a, b in spans
                       for lo, hi in covered):
                    said.append("The description for %s gives it this place, "
                                "and that for another slot gives a part of it "
                                "to something else. Only one of them holds "
                                "for what is there now." % where)
                if part.attributes & androidsuper.UPDATED:
                    said.append("Android was updating it: its newest content "
                                "can be in snapshots outside this partition, "
                                "which Strata does not read.")
                if part.attributes & androidsuper.DISABLED:
                    said.append("Android has it switched off.")
                if not detected:
                    said.append("No filesystem Strata knows starts here.")
                said += [_short_fat_note(reader, 0, reader.size, detected),
                         _volume_note(reader, 0, reader.size, detected)]
                place = pieces[0][1]
                plain = len(pieces) == 1
                if place is None or place in used:
                    place = (min(spans)[0] if place is None else place)
                    while place in used:
                        place += ss
                    plain = False
                    if len(pieces) == 1:
                        said.append(
                            "It starts at 0x%X, where another that is listed "
                            "there starts." % pieces[0][1])
                used.add(place)
                entry = {
                    "scheme": "Android", "slot": part.name, "name": part.name,
                    "type_id": "-", "type": "Android logical partition",
                    "detected": detected, "android": True,
                    "label": volume_label(reader, 0, detected),
                    "start_sector": place // ss, "offset": place,
                    "sector_count": reader.size // ss, "size": reader.size,
                    "allocated": True, "names": [part.name],
                    "note": " ".join(n for n in said if n) or None}
                if not plain:
                    entry["pieces"] = max(2, len(pieces))
                    entry["shared"] = True
                layout.regions[place] = reader
                covered += spans
                seen[key] = entry
                added.append(entry)
        for entry in added:
            others = entry.pop("names")[1:]
            if others:
                entry["note"] = " ".join(n for n in (
                    entry["note"], "For another slot it is called %s."
                    % ", ".join(others)) if n)
        here = _merged([(p["offset"], min(end, p["offset"] + got.records))]
                       + [(a, b) for a, b in covered if p["offset"] <= a < end])
        for lo, hi in _less((p["offset"], end), here):
            if hi - lo > ss:
                added.append({
                    "scheme": "-", "slot": "Gap", "type_id": "-",
                    "type": "In no Android partition", "label": None,
                    "offset": lo, "size": hi - lo, "start_sector": lo // ss,
                    "sector_count": (hi - lo) // ss, "allocated": False,
                    "android": True})
        p["detected"] = "Android super"
        if got.slots:
            p["container"] = True
        p["note"] = " ".join(n for n in [p.get("note")] + notes + more if n)
        out += sorted(added, key=lambda e: e["offset"])
    layout["partitions"] = out


def open_lost(source, layout):
    """Open the partitions in which nothing is recognised because their first
    sectors are lost, by the copies that file systems keep of them."""
    from . import headers
    for p in layout["partitions"]:
        if p.get("detected") or p.get("container") or p.get("pieces") \
                or p.get("allocated") is False or p["offset"] in layout.regions:
            continue
        try:
            got = headers.restore(region(source, layout, p))
            detected = identify_fs(got, 0) if got else None
        except Exception:
            continue
        if not detected:
            continue
        layout.regions[p["offset"]] = got
        notes = [got.repaired, _volume_note(got, 0, got.size, detected)]
        p.update(detected=detected, label=volume_label(got, 0, detected),
                 note=" ".join(n for n in notes if n))


def open_leftover(source, layout, places=None):
    """List the volumes in the space that no partition table entry covers, or
    on a disk that has no table and is not a volume itself. `places`: where
    a search of all of it found some."""
    from . import leftover, mdraid
    ss = getattr(source, "bytes_per_sector", 512) or 512
    out, found, over = [], 0, []
    for p in layout["partitions"]:
        whole = p["slot"] == "Whole image" and not p.get("detected") \
            and not p.get("container")
        if not whole and (p.get("allocated") is not False or
                          p["slot"] != "Gap" or p.get("md") or p.get("ldm")):
            out.append(p)
            continue
        cursor, end = p["offset"], p["offset"] + p["size"]
        rows, more = leftover.find(source, cursor, end, places or ())
        over += more
        if not rows:
            out.append(p)
            continue
        kind = "Unpartitioned" if whole else p["type"]

        def gap(lo, hi):
            if hi - lo > ss:
                out.append({
                    "scheme": "-", "slot": "Gap", "type": kind, "label": None,
                    "type_id": "-", "start_sector": lo // ss,
                    "sector_count": (hi - lo) // ss, "offset": lo,
                    "size": hi - lo, "allocated": False})

        for at, size, hidden in rows:
            gap(max(cursor, ss), at)        # nothing when they overlap
            found += 1
            detected = identify_fs(source, at)
            notes = [leftover.NOTE, _volume_note(source, at, size, detected)]
            if hidden:
                notes.insert(1, "It is encrypted and does not say how long "
                                "it is: the size shown goes up to what comes "
                                "next.")
            out.append({
                "scheme": "-", "slot": "Lost volume %d" % found,
                "type": "Not in the partition table", "type_id": "-",
                "detected": detected, "label": volume_label(
                    source, at, detected),
                "start_sector": at // ss, "sector_count": size // ss,
                "offset": at, "size": size, "allocated": True, "lost": True,
                "note": " ".join(n for n in notes if n)})
            if at < cursor:
                out[-1]["note"] += (
                    " It starts inside the volume listed before it: they are "
                    "from different times, and at most one of them is whole.")
            cursor = max(cursor, at + size)
        gap(cursor, end)
    layout["partitions"] = out
    if found:
        layout.setdefault("findings", []).append(
            "%d volume%s found that no partition table entry covers. %s" % (
                found, "" if found == 1 else "s",
                "The usual places were looked at, not every sector."
                if places is None else
                "All of the space outside the partitions was searched."))
    for at, size in over:
        layout.setdefault("findings", []).append(
            "At sector %d, outside the partitions, is the first record of a "
            "volume (%s) of %d bytes, %s. It is probably left from an "
            "earlier layout of the disk and is not opened." % (
                at // ss, identify_fs(source, at)
                or mdraid.superblock(source, at) and "Linux RAID"
                or "unknown", size,
                "more than the rest of the disk" if at + size > source.size
                else "which reaches into the partitions there are now"))


def open_apfs(source, layout):
    """An APFS partition is a container that several volumes share: a Mac's
    own disk has five or more, and its users' files are on one of them. The
    partition is read as the first; list each of the others after it."""
    from .fs import apfs
    ss = getattr(source, "bytes_per_sector", 512) or 512
    used = {p["offset"] for p in layout["partitions"]}
    out = []
    for p in layout["partitions"]:
        out.append(p)
        if p.get("detected") != "APFS":
            continue
        try:
            found = list(apfs.ApfsContainer(
                region(source, layout, p)).superblocks())
        except (ValueError, struct.error, IndexError):
            continue
        if not found:
            continue
        names = ['"%s"' % (apfs.volume_name(buf) or "no name")
                 for _oid, _block, buf in found]

        def about(buf):
            role = apfs.volume_role(buf)
            return " macOS uses it as its %s volume." % role if role else ""

        p["label"] = p.get("label") or _clean_label(
            apfs.volume_name(found[0][2]))
        if len(found) == 1:
            continue
        note = ("This APFS container holds %d volumes, which share its space. "
                "This entry shows %s; the others are listed after it.%s"
                % (len(found), names[0], about(found[0][2])))
        p["note"] = " ".join(n for n in (p.get("note"), note) if n)
        block_size = struct.unpack("<I", region(source, layout, p).read_at(
            36, 4))[0]
        for i, (oid, block, buf) in enumerate(found[1:], 1):
            at = p["offset"] + block * block_size
            if at in used:
                continue
            used.add(at)
            title = "%s, volume %d" % (p["slot"], i + 1)
            layout.regions[at] = apfs.VolumeReader(
                source, p["offset"], p["size"], oid, title,
                over=layout.regions.get(p["offset"]))
            out.append({
                "scheme": "APFS", "slot": title, "type_id": "-",
                "type": "APFS volume", "detected": "APFS",
                "name": _clean_label(apfs.volume_name(buf)),
                "label": _clean_label(apfs.volume_name(buf)),
                "start_sector": at // ss, "sector_count": p["size"] // ss,
                "offset": at, "size": p["size"], "allocated": True,
                "pieces": 1, "shared": True, "apfs": True,
                "note": "Volume %d of the %d in the APFS container on %s. It "
                        "shares the container's space, so it has no start or "
                        "size of its own: it is listed at the place of its "
                        "superblock, with the size of the container.%s"
                        % (i + 1, len(found), p["slot"], about(buf))})
    layout["partitions"] = out


def open_ldm(source, layout):
    """List the volumes of Windows dynamic disks in place of the partitions
    that mark them. The partition table does not say what is on such a disk;
    a database of its own does."""
    from . import ldm
    joined = getattr(source, "joined", None)
    bases = [(base, image.size, name) for base, image, name in joined] \
        if joined else [(0, source.size, None)]
    disks, rows = [], layout["partitions"]
    findings = layout.setdefault("findings", [])
    for base, size, _ in bases:
        here = [p for p in rows if base <= p["offset"] < base + size]
        d, why = ldm.on(source, here, base, size)
        if d is not None:
            disks.append(d)
        elif why is not None:
            for p in here:
                if ldm.is_dynamic(p) == "data":
                    text = ("This is a Windows dynamic disk, but %s, so its "
                            "volumes cannot be listed." % why)
                    p["note"] = " ".join(
                        n for n in (p.get("note"), text) if n)
    if not disks:
        return False
    groups, alone = ldm.groups(disks)
    for d in alone:
        findings.append(
            "The disk%s is a Windows dynamic disk, but %s, so its volumes "
            "cannot be listed." % (
                " at 0x%X" % d.base if len(bases) > 1 else "", d.why))
    for g in groups:
        rows = _ldm_group(source, layout, g, rows, len(bases))
    layout["partitions"] = rows
    return bool(groups)


def _ldm_group(source, layout, g, rows, count):
    """`rows` with the volumes of one group of dynamic disks put in."""
    from . import ldm
    ss = getattr(source, "bytes_per_sector", 512) or 512
    findings = layout["findings"]
    findings.extend(g.findings)
    used = sorted((d for d in g.disks if d in g.here.values()),
                  key=lambda d: d.base)
    for d in g.disks:
        where = "" if count < 2 else " (%s, at 0x%X)" % (
            g.disk_name(d) or "a disk", d.base)
        findings.extend(f + where for f in d.findings)
        if d.why:
            findings.append("This dynamic disk's own database cannot be read%s"
                            ": %s. That of another disk is used." % (
                                where, d.why))
        elif d.sequence < g.database.sequence:
            findings.append(
                "The dynamic disk%s has an older description of its group "
                "(change %d) than another disk here (change %d). It was not "
                "attached when the group was last changed." % (
                    where, d.sequence, g.database.sequence))
    text = "Windows dynamic disk%s of the group %s (%s)." % (
        "" if len(used) == 1 else "s", g.name,
        ", ".join(g.known[i].name for i in sorted(g.here)) or
        "not listed in it")
    if g.missing:
        text += " %d of the group's %d disks %s not in this image: %s." % (
            len(g.missing), len(g.known),
            "is" if len(g.missing) == 1 else "are",
            ", ".join(r.name for r in g.missing))
        if count < 2:
            text += (" Volumes over more than one disk can be read with the "
                     "images of all of them: \"Windows dynamic disks\" in the "
                     "RAID dialog.")
    findings.append(text)

    spaces = [(d.start, min(d.start + d.length, d.base + d.size))
              for d in used]

    def within(at):
        return any(a <= at < b for a, b in spaces)

    # What the partition table marks as dynamic goes, and so does what was
    # worked out from it to be free; the rest of the table stays.
    keep, taken = [], []
    for p in rows:
        if ldm.is_dynamic(p) == "data" and within(p["offset"]):
            continue
        if p.get("allocated") is False:
            for a, b in _less((p["offset"], p["offset"] + p["size"]), spaces):
                keep.append(dict(p, offset=a, size=b - a, start_sector=a // ss,
                                 sector_count=(b - a) // ss))
            continue
        if ldm.is_dynamic(p) == "metadata":
            p["note"] = "Where Windows keeps the database of the dynamic disk."
        keep.append(p)
        taken.append((p["offset"], p["offset"] + p["size"]))
    starts = {p["offset"] for p in keep}
    made = []

    def add(at, size, entry, reader=None):
        if at in starts:
            findings.append(
                "The dynamic disk's database places %s where the partition "
                "table has a partition (0x%X), so it is not listed." % (
                    entry["slot"], at))
            return
        starts.add(at)
        made.append(dict({
            "scheme": "Dynamic disk", "type_id": "-", "label": None,
            "detected": None, "start_sector": at // ss,
            "sector_count": size // ss, "offset": at, "size": size,
            "allocated": True, "ldm": True}, **entry))
        if reader is not None:
            layout.regions[at] = reader

    for v in g.volumes:
        kind = g.describe(v)
        title = "%s (%s)" % (v.name, v.hint) if v.hint else v.name
        places, broken = [], False
        for c in g.components(v):
            for part in g.parts(c):
                try:
                    got = g.extent(part)
                except ldm.Refused:
                    broken = True
                    continue
                if got:
                    places.append(got + (g.known[part.disk].name,))
        try:
            reader = g.reader(source, v)
        except ldm.Refused as exc:
            if not places:
                findings.append("%s %s, of %d bytes, is not read: %s." % (
                    kind, title, v.size * ldm.SECTOR, exc))
            for i, (at, n, name) in enumerate(places):
                taken.append((at, at + n))
                add(at, n, {
                    "slot": title if len(places) == 1 else
                    "%s, part %d" % (title, i + 1), "name": title,
                    "type": "Part of a " + kind[0].lower() + kind[1:]
                    if not kind.startswith("RAID") else "Part of a " + kind,
                    "note": "The part of %s that is on %s. The volume cannot "
                            "be read: %s. The raw bytes of this part are "
                            "here." % (title, name, exc)})
            if broken and places:
                findings.append("The dynamic disks' database gives %s a part "
                                "outside its disk." % title)
            continue
        taken.extend((at, at + n) for at, n, _ in places)
        detected = identify_fs(reader, 0)
        notes = [_ldm_note(g, v, reader, places)]
        if not detected:
            notes.append("No filesystem Strata knows starts here.")
        notes += [_short_fat_note(reader, 0, reader.size, detected),
                  _volume_note(reader, 0, reader.size, detected)]
        entry = {"slot": title, "name": title, "type": kind,
                 "detected": detected,
                 "label": volume_label(reader, 0, detected),
                 "note": " ".join(n for n in notes if n) or None}
        first = reader.position(0)
        pieces = len(getattr(reader, "pieces", None) or reader.columns)
        if first is None:               # its first chunk is on a missing disk
            first = min(places)[0]
            entry["shared"] = True
        if pieces > 1:
            entry["pieces"] = pieces
        add(first, reader.size, entry, reader)
        for i, (at, n, name) in enumerate(places):
            if at == first or reader.copies < 2:
                continue
            add(at, n, {
                "slot": "%s, copy on %s" % (title, name), "name": title,
                "type": "Other copy of a mirrored volume",
                "note": "The raw bytes of another copy of %s. It is not read "
                        "as a volume here." % title})
    for a, b in spaces:
        for lo, hi in _less((a, b), taken):
            if hi - lo > ss:
                add(lo, hi - lo, {
                    "scheme": "-", "slot": "Gap", "allocated": False,
                    "type": "In no volume of the dynamic disk"})
    return sorted(keep + made, key=lambda p: p["offset"])


def open_btrfs(source, layout):
    """Read a Btrfs volume with several of its devices here from all of them.
    It is listed where the one written last is; the others are marked as part
    of it."""
    from .fs import btrfsdisks
    found = []
    for p in layout["partitions"]:
        if p.get("detected") == "Btrfs" and p.get("allocated") is not False:
            d = btrfsdisks.device(region(source, layout, p), p)
            if d is not None:
                found.append(d)
                if d.count > 1:
                    layout.plain[p["offset"]] = dict(p), d.reader
    ss = getattr(source, "bytes_per_sector", 512) or 512
    for used, twice in btrfsdisks.groups(found):
        first = used[0]
        reader = btrfsdisks.Devices(used, first.title)
        notes = btrfs_notes(used, twice, reader)
        for d in used[1:] + twice:
            # Not a volume to open or search: that is the one listed first.
            d.part.update({"container": True, "detected": None, "label": None,
                           "type": "Part of a Btrfs volume"})
            d.part["note"] = (
                "Device %d of the Btrfs volume listed as %s, which is read "
                "from all of its devices." % (d.devid, first.title)
                if d not in twice else
                "Another copy of device %d of the Btrfs volume listed as %s. "
                "It is not used." % (d.devid, first.title))
        # Only now, since the reader has the partitions' own regions.
        layout.regions[first.part["offset"]] = reader
        first.part.update({
            "size": reader.size, "sector_count": reader.size // ss,
            "pieces": len(used), "note": " ".join(notes),
            "label": volume_label(reader, 0, "Btrfs")})


def btrfs_notes(used, twice, reader):
    """What to say of a Btrfs volume read from several of its devices."""
    first = used[0]
    listed = ", ".join("%s (device %d)" % (d.title, d.devid)
                       for d in sorted(used, key=lambda d: d.devid))
    notes = ["This Btrfs volume is spread over %d devices, and is read "
             "from the %d here: %s." % (first.count, len(used), listed)]
    if len(used) < first.count:
        notes.append(
            "Files that need a device that is not here cannot be read, "
            "and some can be missing from the folders without a word, "
            "unless the volume keeps a copy or parity of them elsewhere.")
    old = [d for d in used if d.devid in reader.stale]
    if old:
        notes.append(
            "%s %s not written when the volume last was (change %d; the "
            "volume is at %d), so what only %s can be out of date." % (
                ", ".join(d.title for d in old),
                "was" if len(old) == 1 else "were",
                max(d.generation for d in old), first.generation,
                "it has" if len(old) == 1 else "they have"))
    if twice:
        notes.append("%s %s of a device that is here already, and %s not "
                     "used." % (
                         ", ".join(d.title for d in twice),
                         "is another copy" if len(twice) == 1 else
                         "are other copies",
                         "is" if len(twice) == 1 else "are"))
    log = _btrfs_log_note(reader, 0, reader.size)
    if log:
        notes.append(log)
    return notes


def _less(span, others):
    """The parts of `span` that none of `others` covers."""
    out, (lo, hi) = [], span
    for a, b in _merged(others):
        if b <= lo or a >= hi:
            continue
        if a > lo:
            out.append((lo, a))
        lo = max(lo, b)
    if lo < hi:
        out.append((lo, hi))
    return out


def _ldm_note(g, v, reader, places):
    comp = reader.used
    out = []
    if v.hint:
        out.append("Windows last gave it the drive letter %s" % v.hint
                   if v.hint.endswith(":") and len(v.hint) == 2 else
                   "Windows last had it at %s" % v.hint)
        out[-1] += "."
    disks = []
    for p in g.parts(comp):
        name = g.known[p.disk].name if p.disk in g.known else "unknown"
        if name not in disks:
            disks.append(name)
    if len(disks) > 1:
        out.append("It lies over %s, in that order%s." % (
            ", ".join(disks), ", in chunks of %d KB" % (comp.chunk // 2)
            if comp.chunk else ""))
    if reader.copies > 1:
        out.append("Windows keeps %d copies of this volume. The one on %s is "
                   "read." % (reader.copies, ", ".join(disks)))
        gone = [n for c in g.components(v) for n in g.lacks(c)]
        if gone:
            out.append("That on %s is not here." % ", ".join(gone))
        if reader.stale:
            out.append("The other is on a disk with an older description of "
                       "the group, so it can be out of date.")
    if reader.rebuilt:
        out.append("%s is not here. What it held is worked out from the "
                   "other disks' data and parity, and has no place in the "
                   "image." % ", ".join(reader.rebuilt))
    pieces = getattr(reader, "pieces", None)
    if pieces and len(pieces) > 1:
        out.append(_pieces_note(pieces, None))
    elif not pieces:
        out.append("A position on the disk cannot be had by adding to where "
                   "it starts.")
    return " ".join(out)


def open_lvm(source, layout, inside=None, base=0, together=False):
    """List the logical volumes of the LVM2 physical volumes in `layout`
    after the one each starts on. With `inside`, a partition that has been
    unlocked, the physical volume is what `source`, its decrypted bytes,
    holds, and those start at `base` in the image. With `together`, `source`
    is the together.Joined of several such. True if any were added."""
    from . import lvm
    from .ewf import OffsetReader

    if together:
        homes = {at: i.part for at, i in zip(source.starts, source.inners)}
        places = [(at, i.size) for at, i in zip(source.starts,
                                                source.inners)]
        where, inside = source.position, True
    elif inside is None:
        homes = {p["offset"]: p for p in layout["partitions"]
                 if p.get("detected") == "LVM2"}
        for at, p in homes.items():
            layout.plain[at] = dict(p), region(source, layout, p)
        places = [(p["offset"], p["size"]) for p in homes.values()]
        where = None
    else:
        if probe_vbr(source, 0) != "LVM2":
            return False
        homes, places = {0: inside}, [(0, source.size)]
        layout.locked[inside["offset"]] = dict(inside)
        # A volume that is itself in pieces says where each of its bytes is.
        outer = layout.regions.get(inside["offset"])

        def where(at):
            at += base
            return inside["offset"] + at if outer is None \
                else outer.position(at)
    if not places:
        return False
    ss = getattr(source, "bytes_per_sector", 512) or 512
    groups, alone = lvm.groups(source, places)
    added = {at: [] for at in homes}
    used = {p["offset"] for p in layout["partitions"]}

    def home(at):
        return max(o for o in homes if o <= at)

    def add(at, size, reader, entry):
        on_image = at if where is None else where(at)
        if on_image is None or on_image in used:
            layout.setdefault("findings", []).append(
                "The LVM2 metadata places %s where another volume already "
                "starts (0x%X), so it is not listed." % (
                    entry["slot"], on_image or at))
            return
        used.add(on_image)
        entry = dict({
            "scheme": "LVM", "type_id": "-", "label": None, "detected": None,
            "start_sector": on_image // ss, "sector_count": size // ss,
            "offset": on_image, "size": size, "allocated": True}, **entry)
        if together:
            entry["across"] = [i.offset for i in source.inners]
            layout.over[on_image] = source
        elif inside is not None:
            entry["inside"] = inside["offset"]
        if reader is not None:
            layout.regions[on_image] = reader
        added[home(at)].append((at, entry))

    for g in groups:
        covered, refused = [], []
        snapshots = g.snapshots()
        put_together = set()            # stores and pools that were read
        for name in g.volumes:
            title = "%s/%s" % (g.name, name)
            origin = None
            if name in snapshots:
                name, origin = snapshots[name]
            elif not g.visible(name):
                continue
            segs = set()
            try:
                segs = {str(s.get("type")).split("+")[0]
                        for _, _, s in g.segments(name)}
                if "snapshot" in segs and origin is None:
                    continue            # listed by the name it goes by
                pieces = g.pieces(name)
                records = g.records(name)
            except (lvm.Refused, lvm.LvmError) as exc:
                if "thin-pool" not in segs:     # its volumes are named
                    refused.append("%s (%s)" % (title, exc))
                continue
            reader = lvm.PieceReader(source, pieces, title)
            ruled = any(isinstance(b, lvm.Spot) for _, b, _ in pieces)
            if records is None:
                covered.extend(lvm.spans(pieces))
            detected = identify_fs(reader, 0)
            notes = []
            if origin is not None:
                notes.append(
                    "A snapshot of %s/%s: that volume as it was when the "
                    "snapshot was made, with anything written to the snapshot "
                    "since. What has not changed is stored once, for both."
                    % (g.name, origin))
            elif records is not None:
                notes.append(_thin_note(g, name, pieces))
            if records is not None:
                notes.append("It has no start of its own on the disk; the "
                             "offset it is listed at is only where the "
                             "records that say where its parts are begin.")
            if g.merging(name):
                notes.append("Linux was putting a snapshot back over this "
                             "volume. What is read here is what is on the "
                             "disk, part from before and part from after.")
            if ruled:
                notes.append(_ruled_note(segs, pieces))
            elif len(pieces) > 1:
                notes.append(_pieces_note(pieces, where))
            if segs & {"mirror", "raid1"}:
                notes.append("LVM keeps more than one copy of this volume; "
                             "%s is read, and the others are listed as space "
                             "Strata does not read." % (
                                 "one" if g.notes.get(name) else "the first"))
            notes += g.notes.get(name, [])
            if not detected:
                notes.append("Linux swap space." if reader.read_at(
                    4086, 10) in (b"SWAPSPACE2", b"SWAP-SPACE")
                    else "No filesystem Strata knows starts here.")
            for extra in (_short_fat_note(reader, 0, reader.size, detected),
                          _volume_note(reader, 0, reader.size, detected)):
                notes.append(extra)
            entry = {"slot": title, "name": title, "type": "Logical volume",
                     "detected": detected, "lvm": True,
                     "label": volume_label(reader, 0, detected),
                     "note": " ".join(n for n in notes if n) or None}
            if len(pieces) > 1 or records is not None or ruled:
                entry["pieces"] = max(len(pieces), 2 if ruled else 1)
            at = pieces[0][1]
            if ruled and records is None:
                # Its first byte can be in a cache, or on a missing disk.
                at = reader.position(0)
                first = min(lvm.spans(pieces))[0]
                if at is None or segs & {"cache", "writecache"}:
                    at = first
                    entry["shared"] = True
            if ruled:
                put_together |= g.held_in(name)
            if records is not None:
                entry["shared"] = True
                put_together |= g.held_in(name)
                at = records + SECTOR
                while (at if where is None else where(at)) in used:
                    at += SECTOR
            add(at, reader.size, reader, entry)

        def rest(lo, hi, entry):
            """The parts of lo to hi that no volume above covers."""
            for a, b in covered:
                if a < hi and b > lo:
                    if a > lo:
                        rest_at(lo, a, entry)
                    lo = max(lo, b)
                if lo >= hi:
                    return
            rest_at(lo, hi, entry)

        def rest_at(lo, hi, entry):
            add(lo, hi - lo, None if inside is None else
                OffsetReader(source, lo, hi - lo), entry)

        covered = _merged(covered)
        free = []
        for p, start, _ in g.places.values():
            free.append((p.offset, p.offset + p.size))
        for at, size, name in g.owners():
            title = "%s/%s" % (g.name, name)
            note = ("Space LVM gives to %s, which Strata does not put "
                    "together. Its raw bytes are here." % name)
            if name in put_together:
                note = ("Space LVM gives to %s. The volumes kept in it are "
                        "listed by name; its raw bytes, with any that no "
                        "volume uses now, are here." % name)
                if name in snapshots:
                    note = ("What Linux saved for the snapshot %s, which is "
                            "listed by name; the raw bytes are here." % title)
                    title += " (store)"
            rest(at, at + size, {
                "slot": title, "type": "LVM space", "lvm": True,
                "name": title, "note": note})
            covered = _merged(covered + [(at, at + size)])
        for lo, hi in free:
            # The first sector is where the physical volume itself starts.
            lo += SECTOR
            rest(lo, hi, {"slot": "Gap", "allocated": False, "scheme": "-",
                          "type": "Outside the logical volumes (%s)" % g.name,
                          "lvm": True})
        for p, _, _ in g.places.values():
            h = homes[p.offset]
            text = ("An LVM2 physical volume of the volume group %s. The "
                    "logical volumes are listed after it." % g.name)
            if g.missing:
                text += (" %d of the group's %d disks %s not in this image."
                         % (len(g.missing), len(g.missing) + len(g.places),
                            "is" if len(g.missing) == 1 else "are"))
                if inside is None:
                    text += (" Its volumes can be read with the images of "
                             "all its disks: \"LVM disks\" in the RAID "
                             "dialog.")
                else:
                    text += (" If they are encrypted too, unlock them as "
                             "well; if they are other disks, open the images "
                             "of all of them as one first: \"LVM disks\" in "
                             "the RAID dialog.")
            if refused:
                text += " Not read: %s." % "; ".join(refused)
            _lvm_home(h, inside, " ".join([text] + p.findings))
    for at, p, why in alone:
        text = "An LVM2 physical volume. " + why
        if why != "It belongs to no volume group.":
            text += " No logical volumes can be listed from it."
        _lvm_home(homes[at], inside, text, read=False)

    out = []
    for p in layout["partitions"]:
        out.append(p)
        for at, h in homes.items():
            if h is p:
                out.extend(e for _, e in sorted(added[at],
                                                key=lambda x: x[0]))
    layout["partitions"] = out
    return any(added.values())


def _lvm_home(part, inside, text, read=True):
    if inside is None and read:
        part["container"] = True
    if inside is not None:
        text = "It holds a" + text[1:]
    part["note"] = "%s %s" % (part["note"], text) if part.get("note") \
        else text


def _merged(ranges):
    out = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [tuple(r) for r in out]


def spans(reader):
    """[(from, to)] in the image of all that a volume of `layout.regions` is
    kept in."""
    from . import lvm
    return lvm.spans(reader.pieces)


def _ruled_note(kinds, pieces):
    how = "in chunks over several places on the disks"
    if kinds & {"cache", "writecache"}:
        how = "partly in its cache"
    return ("This volume is kept %s, so a position on the disk cannot be had "
            "by adding to where it starts." % how)


def _pieces_note(pieces, where):
    text = ("This volume is in %d pieces on the disk, so a position on the "
            "disk cannot be had by adding to where it starts." % len(pieces))
    if len(pieces) <= 8:
        text += " From the start of the volume: %s." % "; ".join(
            "0x%X %s (0x%X bytes)" % (
                a, "was never written" if b is None else
                "is at 0x%X" % (where(b) if where else b), n)
            for a, b, n in pieces)
    return text


def _thin_note(group, name, pieces):
    text = "A thin volume: LVM gives it space as it is written to."
    never = sum(n for _, b, n in pieces if b is None)
    if never:
        text += (" %d of its %d bytes were never written and read as zeros; "
                 "they are stored nowhere." % (
                     never, pieces[-1][0] + pieces[-1][2]))
    origin = group.segments(name)[0][2].get("origin")
    if isinstance(origin, str):
        text += (" It was made as a snapshot of %s/%s, and what neither has "
                 "changed since is stored once, for both." % (
                     group.name, origin))
    return text


def _scan(source):
    ss = getattr(source, "bytes_per_sector", 512) or 512

    if getattr(source, "memory", False):
        from . import memimage as memimage_mod
        return memimage_mod.scan(source)

    if getattr(source, "logical", False):
        kind = getattr(source, "kind", "folder")
        return {
            "scheme": "None (logical evidence)",
            "findings": list(getattr(source, "findings", [])),
            "partitions": [{
                "scheme": "-", "slot": "Logical evidence",
                "type": {"folder": "Folder", "zip": "Zip archive",
                         "file": "Single file"}.get(kind, "Collection"),
                "detected": "Logical", "type_id": "-",
                "label": getattr(getattr(source, "tree", None), "label", None),
                "start_sector": 0, "sector_count": 0,
                "offset": 0, "size": source.size, "allocated": True,
                "logical": True,
            }],
        }

    if source.read_at(0, 16) == b"ADSEGMENTEDFILE\x00":
        return {
            "scheme": "None (logical image)",
            "findings": [
                "A logical image: a selection of files and their metadata, "
                "not a copy of media. There is no partition table, no "
                "unallocated space and no slack, so nothing here is carved "
                "and no file's position on the original disk is recoverable."
            ],
            "partitions": [{
                "scheme": "-", "slot": "Logical image", "type": "AD1",
                "detected": "AD1", "type_id": "-", "label": None,
                "start_sector": 0, "sector_count": source.size // ss,
                "offset": 0, "size": source.size, "allocated": True,
                "logical": True,
            }],
        }
    scheme, parts, gpt_findings = parse_gpt(
        source, ss, backup_ok=not _ordinary_mbr(source))
    if parts and _ordinary_mbr(source):
        parts, note = _gpt_or_mbr(source, ss, parts)
        gpt_findings = ([note] if note else []) + (
            gpt_findings if parts else [])

    if not parts:
        at_zero = identify_fs(source, 0)
        if at_zero in ("ISO 9660", "UDF") and (parse_mbr(source, ss, [])[1] or
                                      parse_apm(source, [], ss)[1]):
            at_zero = None
        if at_zero:
            whole = {
                "scheme": "-", "slot": "Whole image", "type": at_zero,
                "detected": at_zero, "type_id": "-",
                "start_sector": 0, "sector_count": source.size // ss,
                "offset": 0, "size": source.size, "allocated": True,
                "label": volume_label(source, 0, at_zero),
            }
            notes = [n for n in (
                _short_fat_note(source, 0, source.size, at_zero),
                _volume_note(source, 0, source.size, at_zero)) if n]
            if notes:
                whole["note"] = " ".join(notes)
            return {"scheme": "None (unpartitioned)",
                    "findings": gpt_findings, "partitions": [whole]}
        scheme, parts = parse_mbr(source, ss, gpt_findings)
        if not parts:
            scheme, parts = parse_apm(source, gpt_findings, ss)
        else:
            apm, apm_parts = parse_apm(source, [], ss)
            if apm_parts:
                gpt_findings.append(
                    "This disk also carries an Apple Partition Map, of %d "
                    "partitions, as hybrid CD and USB images do; the MBR "
                    "layout is shown." % len(apm_parts))
            parts, said = bsdlabel.partitions(source, parts, ss)
            gpt_findings += said
        if not parts:
            parts = bsdlabel.whole(source, ss)
            scheme = "BSD disklabel" if parts else scheme
        if scheme == "GPT protective":
            gpt_findings.append(
                "This disk carries a protective MBR, which means it was "
                "written as a GPT disk, but no readable GPT was found at "
                "either the front or the back of the image. The single entry "
                "below is that placeholder — it exists so older tools do not "
                "treat the disk as empty — and is not the layout. The real "
                "layout has been destroyed or is outside this image.")

    if not parts:
        return {"scheme": "None (unpartitioned)",
                "findings": gpt_findings,
                "partitions": [{
                    "label": None,
                    "scheme": "-", "slot": "Whole image", "type":
                    probe_vbr(source, 0) or "Unknown", "type_id": "-",
                    "start_sector": 0, "sector_count": source.size // ss,
                    "offset": 0, "size": source.size, "allocated": True,
                }]}

    for p in parts:
        if p.get("container"):
            # An extended partition holds boot records and the logical
            # partitions listed after it, never a filesystem of its own.
            p["detected"] = None
            p["allocated"] = True
            p["label"] = None
            p["note"] = ("A container for the logical partitions listed "
                         "after it (MBR 5 onwards), not a volume itself.")
            continue
        detected = identify_fs(source, p["offset"])
        if p.get("scheme") == "APM" and p["type"].startswith(
                APM_NOT_VOLUMES):
            # The map's own entry, drivers and patches: Apple's structures,
            # not volumes. They are probed all the same, since the table is
            # the easier thing to falsify, and said to be one if they hold
            # a filesystem.
            p["allocated"] = True
            p["detected"] = detected
            p["label"] = volume_label(source, p["offset"], detected)
            p["note"] = (APM_NOTES.get(p["type"], APM_OTHER_NOTE)
                         if not detected else
                         "The partition map says %s, which is not a volume, "
                         "but a filesystem starts here (%s)." % (
                             p["type"], detected))
            continue
        p["detected"] = detected
        p["allocated"] = True
        p["label"] = volume_label(source, p["offset"], detected)
        if detected and not _is_ordinary(p["type"], detected) \
                and not (detected in ("ISO 9660", "UDF") and not p["offset"]):
            p["note"] = ("Boot record says %s; the partition table says %s. "
                         "The table is the easier of the two to falsify."
                         % (detected, p["type"]))
        elif not detected and p["type"] not in GENERIC_TYPES:
            p["note"] = NO_FILES.get(p["type"]) or _absent_fs_note(source, p)
        for extra in (_short_fat_note(source, p["offset"], p["size"],
                                      detected),
                      _volume_note(source, p["offset"], p["size"], detected)):
            if extra:
                p["note"] = (p["note"] + " " + extra) if p.get("note") \
                    else extra

    disc = _iso_and_table(source, ss, parts, gpt_findings)
    if disc:
        parts = [disc] + parts
    regions = sorted(parts, key=lambda p: p["offset"])
    containers = [(p["offset"], p["offset"] + p["size"]) for p in parts
                  if p.get("container")]
    out = []

    def gaps(lo, hi, trailing=False):
        # Split at container edges: space inside an extended partition is
        # unused but not unpartitioned.
        edges = sorted({lo, hi} | {x for c in containers for x in c
                                   if lo < x < hi})
        for a, b in zip(edges, edges[1:]):
            if b - a <= ss:
                continue
            inside = any(c0 <= a and b <= c1 for c0, c1 in containers)
            kind = ("Unused (inside extended partition)" if inside else
                    "Unpartitioned (trailing)" if trailing and b == hi else
                    "Unpartitioned")
            out.append({
                "scheme": "-", "slot": "Gap", "type": kind,
                "label": None,
                "type_id": "-", "start_sector": a // ss,
                "sector_count": (b - a) // ss,
                "offset": a, "size": b - a,
                "allocated": False,
            })

    cursor, end = ss, source.size
    if scheme == "APM":
        # Block 0, the driver descriptor, is a whole map block.
        cursor = max(ss, parts[-1].get("map_block_size", ss))
    if scheme == "GPT":
        usable = gpt_usable(source, ss)
        if usable:
            cursor, end = max(ss, usable[0]), usable[1]
    for p in regions:
        if p["offset"] > cursor + ss:
            gaps(cursor, p["offset"])
        out.append(p)
        # A container's space is accounted for by what is inside it, so the
        # gaps between its logical partitions are shown too.
        cursor = max(cursor, p["offset"] if p.get("container")
                     else p["offset"] + p["size"])
    if end - cursor > ss:
        gaps(cursor, end, trailing=True)
    return {"scheme": scheme, "partitions": out,
            "findings": gpt_findings}


def identities(source, layout=None):
    """Volume identities for each detected filesystem in an image.

    Returns [{"part": <partition offset>, "key": "<scheme>:<id>"}] for every
    partition whose filesystem exposes a stable volume identifier.  Partitions
    without one (FAT, HFS+, logical folders) are omitted.
    """
    # Imported here rather than at module level: ewf and fs.ntfs are heavier
    # modules and volume.py is imported on nearly every code path.
    from .ewf import OffsetReader
    from .fs import ntfs

    layout = layout or scan(source)
    found = []
    for p in layout["partitions"]:
        if not p.get("detected"):
            continue
        if p.get("logical") and p.get("detected") == "Logical":
            continue
        try:
            src = region(source, layout, p)
            info = ntfs.open_fs(src).info()
        except Exception:
            # Encrypted volumes, unsupported filesystems, damaged boot
            # records: identity extraction must never fail an acquire.
            continue
        kind = info.get("type")
        if kind == "NTFS":
            value = info.get("serial")
            key = "ntfs:" + value if value else None
        elif kind == "exFAT":
            value = info.get("serial")
            key = "exfat:" + value if value else None
        elif kind == "ext4":
            value = info.get("uuid")
            key = "ext4:" + value if value else None
        elif kind == "APFS":
            value = info.get("uuid")
            key = "apfs:" + value if value else None
        elif kind == "AD1":
            value = info.get("volume_serial")
            key = "ad1:" + value if value else None
        else:
            key = None
        if not key:
            continue
        found.append({"part": p["offset"], "key": key})
    return found
