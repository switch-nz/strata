"""Memory image builders for tests: LiME and Microsoft crash dumps written
from a physical address space the caller supplies, so what each address
holds is known before any reader sees the file.

`memory` is a callable read(address, length) -> bytes (or a bytes object);
`ranges` are (physical address, length) pairs, page aligned for crash dumps.
Only the fields the container needs are filled; everything else in a crash
dump header is the "PAGE" fill Windows itself writes.
"""

import struct

PAGE = 0x1000


def _reader(memory):
    if callable(memory):
        return memory
    return lambda at, n: bytes(memory[at:at + n]).ljust(n, b"\0")


def _copy(out, read, at, n):
    while n:
        k = min(n, 1 << 22)
        out.write(read(at, k))
        at += k
        n -= k


def write_lime(path, memory, ranges, version=1, trailing=b""):
    read = _reader(memory)
    with open(path, "wb") as out:
        for at, n in ranges:
            out.write(struct.pack("<IIQQ8s", 0x4C694D45, version, at,
                                  at + n - 1, b"\0" * 8))
            _copy(out, read, at, n)
        out.write(trailing)


def _header(wide, dump_type, build=19041, machine=None, dtb=0x1AD000,
            systime=0x01DB8EB6F7A2C000):
    size = 0x2000 if wide else 0x1000
    h = bytearray(b"PAGE" * (size // 4))
    h[0:8] = b"PAGEDU64" if wide else b"PAGEDUMP"
    struct.pack_into("<II", h, 8, 0xF, build)
    if wide:
        struct.pack_into("<Q", h, 0x10, dtb)
        struct.pack_into("<II", h, 0x30, machine or 0x8664, 2)
        struct.pack_into("<I", h, 0x38, 0xE2)
        struct.pack_into("<I", h, 0xF98, dump_type)
        struct.pack_into("<Q", h, 0xFA8, systime)
    else:
        struct.pack_into("<I", h, 0x10, dtb)
        struct.pack_into("<II", h, 0x20, machine or 0x14C, 1)
        struct.pack_into("<I", h, 0x28, 0xE2)
        h[0x5C] = 0
        struct.pack_into("<I", h, 0xF88, dump_type)
        struct.pack_into("<Q", h, 0xFC0, systime)
    return h


def write_complete_dump(path, memory, ranges, wide=True, pages=None,
                        truncate=None, trailing=b"", **kw):
    """A complete memory dump (type 1): runs listed in the header, pages
    stored after it in run order. `pages` overrides the header's total."""
    read = _reader(memory)
    h = _header(wide, 1, **kw)
    at = 0x88 if wide else 0x64
    total = sum(n for _, n in ranges) // PAGE
    struct.pack_into("<II", h, at, len(ranges),
                     total if pages is None else pages)
    for i, (base, n) in enumerate(ranges):
        if wide:
            struct.pack_into("<QQ", h, at + 16 + 16 * i, base // PAGE,
                             n // PAGE)
        else:
            struct.pack_into("<II", h, at + 8 + 8 * i, base // PAGE,
                             n // PAGE)
    with open(path, "wb") as out:
        out.write(h)
        for base, n in ranges:
            _copy(out, read, base, n)
        out.write(trailing)
        if truncate is not None:
            out.truncate(truncate)


def write_bitmap_dump(path, memory, ranges, bits, wide=True, kernel=False,
                      pages=None, truncate=None, trailing=b"", **kw):
    """A bitmap dump (type 5): one bit per physical page up to `bits`,
    pages stored in address order after the bitmap."""
    read = _reader(memory)
    h = _header(wide, 5, **kw)
    bitmap = bytearray((bits + 7) // 8)
    count = 0
    for base, n in ranges:
        for p in range(base // PAGE, (base + n) // PAGE):
            bitmap[p // 8] |= 1 << (p % 8)
            count += 1
    first = len(h) + 0x38 + len(bitmap)
    first = (first + PAGE - 1) // PAGE * PAGE
    summary = bytearray(0x38)
    summary[0:8] = (b"SDMP" if kernel else b"FDMP") + b"DUMP"
    struct.pack_into("<QQQ", summary, 0x20, first,
                     count if pages is None else pages, bits)
    with open(path, "wb") as out:
        out.write(h)
        out.write(summary)
        out.write(bitmap)
        out.write(b"\0" * (first - out.tell()))
        for base, n in sorted(ranges):
            _copy(out, read, base, n)
        out.write(trailing)
        if truncate is not None:
            out.truncate(truncate)
