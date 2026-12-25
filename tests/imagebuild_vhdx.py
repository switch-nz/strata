"""Builds small Hyper-V VHDX images for tests and the fuzzer.

Layout follows MS-VHDX where engine/vhdx.py reads it: file type identifier
at 0, two headers at 64 and 128 KiB, two region tables at 192 and 256 KiB,
the metadata region at 320 KiB, the BAT at 448 KiB and payload blocks from
1 MiB.  Checksums are real CRC-32C.  The metadata items sit right after
the item table rather than at the 64 KiB the spec asks for, which keeps
the metadata region small enough to fuzz; the parser does not care.
"""

import os
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import vhdx  # noqa: E402

MIB = 1 << 20
METADATA_AT = 0x50000
BAT_AT = 0x70000
DATA_AT = MIB


def _with_crc(block, at=4):
    block = bytearray(block)
    struct.pack_into("<I", block, at, 0)
    struct.pack_into("<I", block, at, vhdx.crc32c(bytes(block)))
    return bytes(block)


DATA_GUID = uuid.UUID(int=0xDA7A)


def _header(seq, data_guid=DATA_GUID):
    h = bytearray(4096)
    h[:4] = b"head"
    struct.pack_into("<Q", h, 8, seq)
    h[16:32] = uuid.UUID(int=seq + 1).bytes_le       # file write guid
    h[32:48] = data_guid.bytes_le
    # The log guid stays zero: no active log.
    struct.pack_into("<HHIQ", h, 64, 0, 1, MIB, 4 * MIB)
    return _with_crc(h)


LOG_GUID = uuid.UUID(int=0x106)


def log_entry(seq, tail, changes, guid=LOG_GUID, flushed=0, last=0):
    """One entry of the log. `changes`: (offset, 4096 bytes) or (offset, a
    number of zeros)."""
    first = -(-(64 + 32 * len(changes)) // 4096) * 4096
    pages = [d for _, d in changes if not isinstance(d, int)]
    raw = bytearray(first + 4096 * len(pages))
    raw[:4] = b"loge"
    struct.pack_into("<IIQII", raw, 8, len(raw), tail, seq, len(changes), 0)
    raw[32:48] = guid.bytes_le
    struct.pack_into("<QQ", raw, 48, flushed, last)
    at = first
    for i, (where, what) in enumerate(changes):
        d = 64 + 32 * i
        if isinstance(what, int):
            struct.pack_into("<4sIQQQ", raw, d, b"zero", 0, what, where, seq)
            continue
        struct.pack_into("<4s4s8sQQ", raw, d, b"desc", what[4092:], what[:8],
                         where, seq)
        struct.pack_into("<4sI", raw, at, b"data", seq >> 32)
        raw[at + 8:at + 4092] = what[8:4092]
        struct.pack_into("<I", raw, at + 4092, seq & 0xFFFFFFFF)
        at += 4096
    return _with_crc(raw)


def with_log(image, entries, guid=LOG_GUID):
    """`image` with a log, kept at its end, that holds `entries`: (offset in
    the log, bytes) pairs, wrapped around at 1 MiB."""
    image += bytes(-len(image) % MIB)
    ring = bytearray(MIB)
    for at, raw in entries:
        for i in range(0, len(raw), 4096):
            p = (at + i) % MIB
            ring[p:p + 4096] = raw[i:i + 4096]
    out = bytearray(image + ring)
    for seq, off in enumerate(vhdx.HEADER_OFFSETS, 1):
        h = bytearray(out[off:off + 4096])
        h[48:64] = guid.bytes_le
        struct.pack_into("<IQ", h, 68, MIB, len(image))
        out[off:off + 4096] = _with_crc(h)
    return bytes(out)


def _region_table(regions):
    t = bytearray(65536)
    t[:4] = b"regi"
    struct.pack_into("<I", t, 8, len(regions))
    for i, (guid, off, length, required) in enumerate(regions):
        base = 16 + i * 32
        t[base:base + 16] = guid.bytes_le
        struct.pack_into("<QII", t, base + 16, off, length, required)
    return _with_crc(t)


def parent_locator(entries, kind=vhdx.VHDX_PARENT):
    head = bytearray(20 + 12 * len(entries))
    head[:16] = kind.bytes_le
    struct.pack_into("<H", head, 18, len(entries))
    text = bytearray()
    for i, (key, value) in enumerate(entries):
        k, v = key.encode("utf-16-le"), value.encode("utf-16-le")
        struct.pack_into("<IIHH", head, 20 + 12 * i, len(head) + len(text),
                         len(head) + len(text) + len(k), len(k), len(v))
        text += k + v
    return bytes(head + text)


def metadata_area(size, block_size=MIB, logical=512, physical=4096,
                  has_parent=False, override=None, locator=None):
    """`override` maps a metadata item GUID to raw bytes that replace its
    value, to build damaged items."""
    items = [
        (vhdx.META_FILE_PARAMETERS,
         struct.pack("<II", block_size, 2 if has_parent else 0)),
        (vhdx.META_VIRTUAL_DISK_SIZE, struct.pack("<Q", size)),
        (vhdx.META_LOGICAL_SECTOR_SIZE, struct.pack("<I", logical)),
        (vhdx.META_PHYSICAL_SECTOR_SIZE, struct.pack("<I", physical)),
        (vhdx.META_PAGE83, uuid.UUID(int=0x535452415441).bytes_le),
    ]
    if locator is not None:
        items.append((vhdx.META_PARENT_LOCATOR, parent_locator(locator)))
    items = [(g, (override or {}).get(g, v)) for g, v in items]
    table = 32 + 32 * len(items)
    m = bytearray(table)
    m[:8] = b"metadata"
    struct.pack_into("<H", m, 10, len(items))
    for i, (guid, value) in enumerate(items):
        base = 32 + i * 32
        m[base:base + 16] = guid.bytes_le
        struct.pack_into("<III", m, base + 16, len(m), len(value), 0)
        m += value
    return bytes(m)


def bat_area(size, present, block_size=MIB, logical=512, zero=()):
    """`present` maps a block number to its file offset."""
    chunk_ratio = ((1 << 23) * logical) // block_size
    count = -(-size // block_size)
    bat = bytearray(8 * (count + (count - 1) // chunk_ratio + 1))
    for n in range(count):
        idx = n + n // chunk_ratio
        if n in present:
            entry = present[n] | vhdx.FULLY_PRESENT
        elif n in zero:
            entry = vhdx.ZERO
        else:
            entry = vhdx.NOT_PRESENT
        struct.pack_into("<Q", bat, idx * 8, entry)
    return bytes(bat)


def assemble(metadata, bat, payload, data_guid=DATA_GUID):
    """A whole file from a metadata region, a BAT and the payload that
    starts at 1 MiB."""
    if len(metadata) > BAT_AT - METADATA_AT or len(bat) > DATA_AT - BAT_AT:
        raise ValueError("metadata or BAT too large for this layout")
    out = bytearray(DATA_AT)
    out[:8] = vhdx.SIGNATURE
    creator = "strata test".encode("utf-16-le")
    out[8:8 + len(creator)] = creator
    out[0x10000:0x11000] = _header(1, data_guid)
    out[0x20000:0x21000] = _header(2, data_guid)
    regions = [(vhdx.BAT_REGION, BAT_AT, len(bat), 1),
               (vhdx.METADATA_REGION, METADATA_AT, len(metadata), 1)]
    for off in vhdx.REGION_OFFSETS:
        out[off:off + 65536] = _region_table(regions)
    out[METADATA_AT:METADATA_AT + len(metadata)] = metadata
    out[BAT_AT:BAT_AT + len(bat)] = bat
    return bytes(out + payload)


def build(size, blocks, block_size=MIB, logical=512, physical=4096,
          has_parent=False, zero=()):
    """A dynamic VHDX of `size` bytes.  `blocks` maps a block number to its
    content (padded to block_size); those blocks are stored fully present,
    blocks in `zero` are marked ZERO and the rest NOT_PRESENT."""
    payload = bytearray()
    present = {}
    for n in sorted(blocks):
        present[n] = DATA_AT + len(payload)
        payload += blocks[n][:block_size].ljust(block_size, b"\0")
    return assemble(
        metadata_area(size, block_size, logical, physical, has_parent),
        bat_area(size, present, block_size, logical, zero),
        bytes(payload))


def build_child(size, full, partial, locator, data_guid=uuid.UUID(int=0xC),
                block_size=MIB, logical=512, zero=(), bitmap=True):
    """A differencing VHDX. `full`: {block: data}; `partial`: {block: (data,
    set of the sectors that are its own)}."""
    ratio = ((1 << 23) * logical) // block_size
    count = -(-size // block_size)
    chunks = -(-count // ratio)
    bat = bytearray(8 * chunks * (ratio + 1))
    payload = bytearray()

    def put(idx, state, data=None):
        at = 0
        if data is not None:
            at = DATA_AT + len(payload)
            payload.extend(data.ljust(-(-len(data) // MIB) * MIB, b"\0"))
        struct.pack_into("<Q", bat, idx * 8, at | state)
    bitmaps = {}
    for n in sorted(set(full) | set(partial) | set(zero)):
        idx = n + n // ratio
        if n in full:
            put(idx, vhdx.FULLY_PRESENT, full[n].ljust(block_size, b"\0"))
        elif n in partial:
            data, mine = partial[n]
            put(idx, vhdx.PARTIALLY_PRESENT, data.ljust(block_size, b"\0"))
            bits = bitmaps.setdefault(n // ratio, bytearray(MIB))
            for s in mine:
                s += n % ratio * (block_size // logical)
                bits[s >> 3] |= 1 << (s & 7)
        else:
            put(idx, vhdx.ZERO)
    for chunk, bits in bitmaps.items():
        if bitmap:
            put((chunk + 1) * (ratio + 1) - 1, vhdx.FULLY_PRESENT, bits)
    return assemble(metadata_area(size, block_size, logical, has_parent=True,
                                  locator=locator),
                    bytes(bat), bytes(payload), data_guid)


SMALL_BLOCKS = {0: bytes(range(256)) * 16, 2: b"\xA5" * 4096}


def small_parts():
    """(metadata, bat, payload) of a 4 MiB disk with blocks 0 and 2
    present, 1 zero and 3 not present: the fuzz seed."""
    size = 4 * MIB
    payload = bytearray()
    present = {}
    for n in sorted(SMALL_BLOCKS):
        present[n] = DATA_AT + len(payload)
        payload += SMALL_BLOCKS[n].ljust(MIB, b"\0")
    return (metadata_area(size), bat_area(size, present, zero=(1,)),
            bytes(payload))


def build_small():
    return assemble(*small_parts())
