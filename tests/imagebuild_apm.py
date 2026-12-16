"""Build disks partitioned with an Apple Partition Map, in memory.

Block 0 is the driver descriptor record ("ER", the block size, the block
count); the map's entries ("PM") follow in blocks 1 to N, the first of them
describing the map itself; then the partitions, each starting on a block.
Space no partition uses is described by an Apple_Free entry, as Apple's
tools write it. Laid out as Inside Macintosh: Devices describes and as
parted and hdiutil write it; cross-checked against libvsapm and The Sleuth
Kit (tests/crosscheck.py --case 'apm*')."""

import struct


def _entry(count, start, length, name, ptype, status=0x33):
    e = bytearray(512)
    struct.pack_into(">2sHIII", e, 0, b"PM", 0, count, start, length)
    e[16:16 + len(name)] = name.encode("mac_roman")
    e[48:48 + len(ptype)] = ptype.encode("ascii")
    struct.pack_into(">III", e, 80, 0, length, status)
    return bytes(e)


def build(partitions, block=512, map_blocks=63, gap_blocks=0, tail_blocks=8):
    """`partitions` is [(type, name, data)]. Each starts on a block, after
    `gap_blocks` free blocks (described by an Apple_Free entry) when given."""
    entries = []                       # (start, length, name, type)
    pos = 1 + map_blocks
    for ptype, name, data in partitions:
        if gap_blocks:
            entries.append((pos, gap_blocks, "", "Apple_Free"))
            pos += gap_blocks
        length = -(-len(data) // block)
        entries.append((pos, length, name, ptype))
        pos += length
    if tail_blocks:
        entries.append((pos, tail_blocks, "", "Apple_Free"))
        pos += tail_blocks
    count = len(entries) + 1
    if count > map_blocks:
        raise ValueError("too many entries for the map")
    img = bytearray(pos * block)
    struct.pack_into(">2sHI", img, 0, b"ER", block, pos)
    at = block
    img[at:at + 512] = _entry(count, 1, map_blocks, "Apple",
                              "Apple_partition_map", 0x3)
    for i, (start, length, name, ptype) in enumerate(entries):
        at = (i + 2) * block
        img[at:at + 512] = _entry(count, start, length, name, ptype,
                                  0 if ptype == "Apple_Free" else 0x33)
    data_of = iter(d for _t, _n, d in partitions)
    for start, length, name, ptype in entries:
        if ptype == "Apple_Free":
            continue
        data = next(data_of)
        img[start * block:start * block + len(data)] = data
    return bytes(img)
