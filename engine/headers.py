"""Volumes whose first sectors are lost, read by the copies they keep.

Where nothing is recognised at the start of a partition, the places are looked
at where file systems keep a copy of their first record: NTFS in the last
sector, FAT32 and exFAT a few sectors in, ext and XFS further on in the volume,
HFS+ next to its end, APFS among its checkpoints, Btrfs at 64 MB, LUKS2 after
the first header; of BitLocker the metadata is looked for. The copy has
to agree with itself, with the size of the partition and with what it points
at. The volume is then read with the copy in place of what is lost; the image
is not changed, and the partition's entry says so. The copy may be of a volume
that was there before what is there now, and that is said too."""

import hashlib
import struct

from . import bitlocker, luks
from .vhdx import crc32c

MAX_AGS = 64


class Patched(object):
    """`source` with some bytes of it read as others."""

    def __init__(self, source, patches, text):
        self.source, self.patches = source, patches
        self.size = source.size
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)
        self.repaired = text

    def read_at(self, offset, length):
        out = self.source.read_at(offset, length)
        for at, raw in self.patches:
            lo, hi = max(at, offset), min(at + len(raw), offset + len(out))
            if lo < hi:
                out = bytearray(out)
                out[lo - offset:hi - offset] = raw[lo - at:hi - at]
        return bytes(out)


def _ntfs(src):
    size = src.bytes_per_sector
    at = src.size // size * size - size
    raw = src.read_at(at, size)
    if raw[3:11] != b"NTFS    " or raw[510:512] != b"\x55\xAA":
        return None
    sector, per = struct.unpack_from("<HB", raw, 11)
    total, table, mirror = struct.unpack_from("<QQQ", raw, 40)
    if per > 128:
        per = 1 << 256 - per
    if sector not in (512, 1024, 2048, 4096) or not per \
            or total * sector > src.size:
        return None
    if not any(src.read_at(n * per * sector, 4) in (b"FILE", b"BAAD")
               for n in (table, mirror)):
        return None
    return [(0, raw)], "the last sector"


def _fat32(src):
    size = src.bytes_per_sector
    for at in (6, 12):
        raw = src.read_at(at * size, size)
        if raw[82:90] != b"FAT32   " or raw[510:512] != b"\x55\xAA":
            continue
        sector, per, reserved, fats = struct.unpack_from("<HBHB", raw, 11)
        total, = struct.unpack_from("<I", raw, 32)
        if sector not in (512, 1024, 2048, 4096) or not per or not fats \
                or at * size >= reserved * sector \
                or total * sector > src.size + sector:
            continue
        if src.read_at(reserved * sector + 1, 2) != b"\xff\xff":
            continue            # the allocation table's first entry
        return [(0, raw)], "sector %d" % at
    return None


def _exfat(src):
    for shift in range(9, 13):
        size = 1 << shift
        raw = src.read_at(12 * size, 12 * size)
        if raw[3:11] != b"EXFAT   " or len(raw) < 12 * size \
                or raw[108] != shift:
            continue
        total = 0
        for n, b in enumerate(raw[:11 * size]):
            if n not in (106, 107, 112):
                total = ((total << 31 | total >> 1) + b) & 0xFFFFFFFF
        if struct.unpack_from("<I", raw, 11 * size)[0] == total:
            return [(0, raw)], "sector 12"
    return None


def _ext(src):
    for size in (4096, 1024, 2048, 65536, 8192, 16384, 32768):
        first = 1 if size == 1024 else 0
        for group in (1, 3, 5, 7):
            at = (group * 8 * size + first) * size
            raw = src.read_at(at, 1024)
            if len(raw) < 1024:
                break
            count, = struct.unpack_from("<I", raw, 4)
            start, shift = struct.unpack_from("<II", raw, 20)
            per, = struct.unpack_from("<I", raw, 32)
            mine, = struct.unpack_from("<H", raw, 90)
            if raw[56:58] != b"\x53\xEF" or 1024 << (shift & 31) != size \
                    or start != first or per != 8 * size or mine != group \
                    or count * size > src.size:
                continue
            return [(1024, raw)], "block group %d" % group
    return None


def _xfs(src):
    blocks = src.size // 4096
    tried = set()
    for n in range(2, MAX_AGS + 1):
        for total in (blocks, blocks - 1):
            for up in (0, 1):
                at = (total // n + up) * 4096
                if at in tried or at <= 0:
                    continue
                tried.add(at)
                raw = src.read_at(at, 512)
                if raw[:4] != b"XFSB":
                    continue
                size, = struct.unpack_from(">I", raw, 4)
                count, = struct.unpack_from(">Q", raw, 8)
                per, groups = struct.unpack_from(">II", raw, 84)
                if per * size != at or count * size > src.size \
                        or not 1 < groups <= count // per + 1:
                    continue
                uuid = raw[32:48]
                # Only some copies are told where the root folder is.
                for g in (groups - 1, groups // 2, 1):
                    raw = src.read_at(g * at, 512)
                    if raw[:4] == b"XFSB" and raw[32:48] == uuid \
                            and raw[56:64] not in (b"\xff" * 8, bytes(8)):
                        return [(0, raw)], "allocation group %d" % g
    return None


def _hfsplus(src):
    at = src.size // 512 * 512 - 1024
    raw = src.read_at(at, 512)
    if raw[:4] not in (b"H+\0\4", b"HX\0\5"):
        return None
    size, total = struct.unpack_from(">II", raw, 40)
    if size < 512 or size & size - 1 or not 0 <= src.size - total * size < size:
        return None
    return [(1024, raw)], "the end of the volume"


def _apfs(src):
    from .fs.apfs import _object_ok
    best = None
    for size in (4096, 8192, 16384, 32768, 65536):
        for n in range(1, 1024):
            raw = src.read_at(n * size, size)
            if len(raw) < size:
                break
            if raw[32:36] != b"NXSB" or \
                    struct.unpack_from("<I", raw, 36)[0] != size \
                    or struct.unpack_from("<Q", raw, 40)[0] * size > src.size \
                    or not _object_ok(raw):
                continue
            # The object map knows its own place, counted from the start of
            # the container: that has to be the start of this partition.
            omap, = struct.unpack_from("<Q", raw, 160)
            found = src.read_at(omap * size, size)
            if len(found) < size or not _object_ok(found) or \
                    struct.unpack_from("<Q", found, 8)[0] != omap:
                continue
            xid, = struct.unpack_from("<Q", raw, 16)
            if best is None or xid > best[0]:
                best = (xid, raw, n)
        if best:
            return [(0, best[1])], "a checkpoint, block %d" % best[2]
    return None


def _btrfs(src):
    for at, name in ((64 << 20, "64 MB"), (256 << 30, "256 GB")):
        raw = src.read_at(at, 4096)
        if raw[64:72] != b"_BHRfS_M" or \
                struct.unpack_from("<Q", raw, 48)[0] != at:
            continue
        kind, = struct.unpack_from("<H", raw, 196)
        if kind == 0 and crc32c(raw[32:]) != struct.unpack_from(
                "<I", raw)[0]:
            continue
        raw = bytearray(raw)
        struct.pack_into("<Q", raw, 48, 65536)      # its own place
        if kind == 0:
            struct.pack_into("<I", raw, 0, crc32c(bytes(raw[32:])))
        return [(65536, bytes(raw))], name
    return None


def _ufs(src):
    from .fs import ufs
    raw = src.read_at(0, 512 << 10)
    for magic in (b"\x54\x19\x01\0", b"\0\x01\x19\x54",
                  b"\x19\x01\x54\x19", b"\x19\x54\x01\x19"):
        end = raw.find(magic, 1372)
        while end >= 0:
            at = end - 1372
            try:
                sb = ufs.Super(raw[at:at + ufs.SB_SIZE])
                if sb.super_at * sb.fragment == at and \
                        sb.size <= src.size + sb.block:
                    first = 65536 if sb.two else 8192
                    if at != first:
                        return [(first, sb.raw)], "%d KB" % (at >> 10)
            except ValueError:
                pass
            end = raw.find(magic, end + 1)
    return None


def _luks(src):
    got = luks.second_header(src)
    if got is None:
        return None
    raw = bytearray(got[1])
    raw[:6] = luks.MAGIC
    struct.pack_into(">Q", raw, 256, 0)             # its own place
    raw[448:512] = bytes(64)
    total = hashlib.new(luks._cstr(raw[72:104]), bytes(raw)).digest()
    raw[448:448 + len(total)] = total
    return [(0, bytes(raw))], "%d KB" % (got[0] >> 10)


def _bitlocker(src):
    got = bitlocker.first_sector(src)
    return got and ([(0, got[0])], "%.1f MB" % (got[1] / 1048576.0))


KINDS = ((_ntfs, "boot sector"), (_exfat, "boot sector"),
         (_fat32, "boot sector"), (_hfsplus, "volume header"),
         (_ext, "superblock"), (_xfs, "superblock"), (_ufs, "superblock"),
         (_btrfs, "superblock"), (_apfs, "container superblock"),
         (_luks, "first header"), (_bitlocker, None))

TEXT = ("The %s of this volume is lost. The volume is read with the copy "
        "of it from %s. The copy can be older than what was lost, or be "
        "left from a volume that was here before.")
BITLOCKER = ("The first sector of this BitLocker volume is lost. Its metadata "
             "was found %s into the volume and says all that is needed to "
             "unlock and read it.")


def restore(source):
    """`source`, a volume in which nothing was recognised, as a Patched one
    that can be opened; None when no copy is found."""
    for find, what in KINDS:
        try:
            got = find(source)
        except (struct.error, IndexError, ValueError):
            got = None
        if got:
            return Patched(source, got[0], TEXT % (what, got[1]) if what
                           else BITLOCKER % got[1])
    return None
