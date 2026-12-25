"""Volume Shadow Copy builders.

``add_stores()`` writes shadow-copy records into a volume, encoded directly
from libvshadow's description of the format (no engine imports): the volume
header at 0x1E00, the catalog, and for each store its header, block list and
bitmaps. libvshadow opens what it writes and reads the same bytes from it
(tests/crosscheck_vss.py checks that).

``build_vss_disk()`` is an NTFS volume from :mod:`tests.imagebuild_ntfs` with
two snapshots; its docstring gives the layout.
"""

import struct
import uuid

from tests.imagebuild_ntfs import build_ntfs, pattern

VSS_GUID = uuid.UUID("3808876b-c176-4e48-b7ae-04046e6cc752")
VOLUME_ID = uuid.UUID("de81cbfd-aa8b-11eb-9339-8cdcd4557abc")
BLOCK = 0x4000                   # every record and data block is 16 KiB
CHUNK = 512                      # what one bit of an overlay's bitmap covers
FORWARDER, OVERLAY, NOT_USED = 1, 2, 4
DESCRIPTORS = (BLOCK - 128) // 32

MACHINE = "SNAPBOX"
SERVICE_MACHINE = "SNAPSRV"
CREATED = 0x01D9A0B0C0D0E0F0     # 2023-06-17T00:14:59.374308Z
MINUTE = 60 * 10 ** 7


def block_header(record_type, relative, offset, following, info_size=0):
    return (VSS_GUID.bytes_le
            + struct.pack("<IIQQQQ", 1, record_type, relative, offset,
                          following, info_size)).ljust(128, b"\x00")


def chain(record_type, offsets, pieces, relative=0):
    """[(offset, block)]: pieces of data in blocks that each name the next."""
    out = []
    for i, (offset, piece) in enumerate(zip(offsets, pieces)):
        following = offsets[i + 1] if i + 1 < len(pieces) else 0
        out.append((offset, (block_header(record_type,
                                          relative + i * BLOCK, offset,
                                          following)
                             + piece).ljust(BLOCK, b"\x00")))
    return out


def store_id(number):
    return uuid.UUID(int=(0xDE81CC22 + number << 96) | 0x11EB93398CDCD4557ABC)


def copy_id(number):
    return uuid.UUID(int=(0x2C6C6CC8 + number << 96) | 0x4ADD838AE8F6)


def store_header(number, offset, machine=MACHINE, service=SERVICE_MACHINE,
                 context=0x1D, flags=0x42001D):
    info = bytearray(64)
    info[16:32] = copy_id(number).bytes_le
    info[32:48] = copy_id(number + 100).bytes_le
    struct.pack_into("<III", info, 48, context, 1, flags)
    for name in (machine, service):
        raw = name.encode("utf-16-le")
        info += struct.pack("<H", len(raw)) + raw
    return (block_header(4, 0, offset, 0, len(info))
            + bytes(info)).ljust(BLOCK, b"\x00")


class Store(object):
    """What to write for one snapshot, oldest first.

    descriptors: (original, relative, offset, flags, bitmap)
    unused / previous: block numbers the current and the previous bitmap mark
    as not in use; None for no such bitmap."""

    def __init__(self, descriptors, unused=(), previous=None, size=None,
                 located=True):
        self.descriptors = list(descriptors)
        self.unused = unused
        self.previous = previous
        self.size = size
        self.located = located


def bitmap_bytes(blocks, total):
    out = bytearray((total + 7) // 8)
    for n in blocks:
        out[n >> 3] |= 1 << (n & 7)
    return bytes(out)


def add_stores(img, stores, at, scattered=False):
    """Write the records of `stores` into the bytearray `img`, from offset
    `at` on. Returns [{"header", "list", "bitmap", "previous"}] by store, and
    the catalog's offset. scattered: spread the catalog over two blocks, out
    of order and with unused entries between."""
    total = len(img) // BLOCK
    free = [at]

    def take(count=1):
        offs = [free[0] + i * BLOCK for i in range(count)]
        free[0] += count * BLOCK
        assert free[0] <= len(img), "the volume is too small for its stores"
        return offs

    def put(blocks):
        for offset, data in blocks:
            img[offset:offset + BLOCK] = data

    catalog = take(2 if scattered else 1)
    where, entries = [], []
    for number, store in enumerate(stores):
        header, = take()
        rows = [struct.pack("<QQQII", *d) for d in store.descriptors]
        pieces = [b"".join(rows[i:i + DESCRIPTORS])
                  for i in range(0, len(rows), DESCRIPTORS)] or [b""]
        lists = take(len(pieces))
        put([(header, store_header(number, header))])
        put(chain(3, lists, pieces, BLOCK))
        maps = []
        for blocks in (store.unused, store.previous):
            if blocks is None:
                maps.append(0)
                continue
            offset, = take()
            put(chain(6, [offset], [bitmap_bytes(blocks, total)]))
            maps.append(offset)
        where.append({"header": header, "list": lists[0], "lists": lists,
                      "bitmap": maps[0], "previous": maps[1]})
        size = len(img) if store.size is None else store.size
        entry = (struct.pack("<QQ", 2, size) + store_id(number).bytes_le
                 + struct.pack("<QQQ", number + 1, 0x40,
                               CREATED + number * MINUTE)
                 ).ljust(128, b"\x00")
        if store.located:
            entry += ((struct.pack("<QQ", 3, lists[0])
                       + store_id(number).bytes_le
                       + struct.pack("<QQQQQQ", header, 0, maps[0], 0, 0,
                                     maps[1])).ljust(128, b"\x00"))
        entries.append(entry)
    if scattered:
        unused = struct.pack("<Q", 1).ljust(128, b"\x00")
        pieces = [unused + unused.join(reversed(entries[1::2])),
                  unused + unused.join(reversed(entries[::2]))]
    else:
        pieces = [b"".join(entries)]
    put(chain(2, catalog, pieces))

    img[0x1E00:0x1E80] = (
        VSS_GUID.bytes_le
        + struct.pack("<IIQQQQQ", 1, 1, 0x1E00, 0x1E00, 0, catalog[0], 0)
        + VOLUME_ID.bytes_le * 2).ljust(128, b"\x00")
    return where, catalog[0]


VOLUME_SIZE = 0x80000
RECORDS_AT = 0x20000
BIG_AT = 0xA000                  # big.bin's first cluster (LCN 40)
OLD_DATA, NEW_DATA = 0x70000, 0x74000
OLD_SEED, NEW_SEED = 9, 11


def build_vss_disk():
    """An NTFS volume (``build_ntfs()``, padded to 0x80000) with two
    snapshots of it.

      0x20000  catalog, then the records of both stores
      0x70000  the older store's copy of the block at 0
      0x74000  the newer store's copy of the block at 0x8000

    big.bin's first cluster is at 0xA000, in the block at 0x8000. Only the
    newer store has that block, so both snapshots hold the bytes
    ``pattern(1024, 11)`` there and the live volume does not: the older one
    has to be read through the newer. The block at 0 differs in the volume's
    unused boot code, in the older snapshot alone.
    """
    volume = build_ntfs()
    img = bytearray(VOLUME_SIZE)
    img[0:len(volume)] = volume
    old = bytearray(img[0:BLOCK])
    old[0x100:0x110] = pattern(16, OLD_SEED)
    img[OLD_DATA:OLD_DATA + BLOCK] = old
    new = bytearray(img[0x8000:0x8000 + BLOCK])
    new[BIG_AT - 0x8000:BIG_AT - 0x8000 + 1024] = pattern(1024, NEW_SEED)
    img[NEW_DATA:NEW_DATA + BLOCK] = new
    add_stores(img, [Store([(0, BLOCK, OLD_DATA, 0, 0)]),
                     Store([(0x8000, BLOCK, NEW_DATA, 0, 0)])], RECORDS_AT)
    return bytes(img)
