"""Where a file in a list is from: the record that says it is, or was, there.

This is a fact and not a grade. An entry of the file table in use and a name
left in the unused end of a folder are read in different ways, and an examiner
who sees which of them it is can judge what it is worth and check it."""

from .fs import extgone
from .nodes import node_of
from .text import t as _t

_FAT = ("FAT", "FAT12", "FAT16", "FAT32", "exFAT")
_EXT = ("ext2", "ext3", "ext4")
_HFS = ("HFS", "HFS+", "HFSX")
_DISC = ("ISO 9660", "EROFS")


def _number(entry):
    n = entry.get("number")
    if n is None:
        n = node_of(entry)
    return n if isinstance(n, int) and n >= 0 else None


def _ext(entry):
    """An inode that is gone was read where it was, or in an older copy."""
    node = entry.get("inode")
    where = node >> 32 if isinstance(node, int) else 0
    if where == extgone.NAME_ONLY:
        return "origin.folder.name"
    if not where:
        return "origin.ext.gone"
    return "origin.ext.disk" if where == extgone.ON_DISK \
        else "origin.ext.journal"


def of(fs, entry):
    """Text for `entry` as this reader lists it. `fs` may be the name of a
    file system, where only that is known."""
    name = fs if isinstance(fs, str) else getattr(fs, "name", "") or ""
    gone = bool(entry.get("deleted"))
    if entry.get("made"):
        return _t("origin.made")
    if name in ("AD1", "Logical"):
        return _t("origin.image.gone" if gone else "origin.image")
    if entry.get("name_only"):
        return _t("origin.ntfs.name" if name == "NTFS"
                  else "origin.folder.name")
    n = _number(entry)
    if name == "NTFS":
        key = "origin.ntfs.gone" if gone else "origin.ntfs"
        return _t(key, n) if n is not None else _t(key + ".bare")
    if name in _FAT:
        return _t("origin.fat.gone" if gone else "origin.fat")
    if name in _DISC:
        return _t("origin.folder")
    if name in _HFS:
        if not gone:
            return _t("origin.hfs")
        return _t("origin.hfs.found", entry["_found"]) \
            if entry.get("_found") else _t("origin.hfs.gone")
    if name in _EXT:
        return _t(_ext(entry) if gone else "origin.ext")
    return _t("origin.volume.gone" if gone else "origin.volume")
