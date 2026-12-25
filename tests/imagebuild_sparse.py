"""Build Apple sparse images (of both kinds), sparse bundles and Android sparse
images."""
import os
import plistlib
import struct
import zlib

SECTOR = 512
RAW, FILL, DONT_CARE, CRC = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4


def sparseimage(disk_size, bands, band=1 << 20, order=None, version=3,
                extra=()):
    """`bands` maps a band's index on the disk to its bytes; `order` is the
    order in which the file holds them. `extra` adds numbers to the list
    after those (0 leaves a place empty)."""
    order = list(order if order is not None else sorted(bands))
    numbers = [n + 1 for n in order] + list(extra)
    total = disk_size // SECTOR
    first, rest = numbers[:1008], numbers[1008:]
    lists, at = [(0, first)], 4096 + 1008 * band
    while rest:
        lists.append((at, rest[:1010]))
        rest = rest[1010:]
        at += 4096 + 1010 * band
    out = bytearray()
    for i, (at, some) in enumerate(lists):
        following = lists[i + 1][0] if i + 1 < len(lists) else 0
        if i == 0:
            head = b"sprs" + struct.pack(">IIIIQQ", version, band // SECTOR, 1,
                                         total & 0xFFFFFFFF, following, total)
            head = head.ljust(64, b"\0")
        else:
            head = b"sprs" + struct.pack(">IIQ", i + 1, 1, following)
            head = head.ljust(56, b"\0")
        out += bytes(at - len(out))
        out += (head + struct.pack(">%dI" % len(some), *some)).ljust(
            4096, b"\0")
        for number in some:
            out += bands.get(number - 1, b"").ljust(band, b"\0")
    return bytes(out)


def bundle(folder, disk_size, bands, band=1 << 20, info=None, token=b""):
    """Write a sparse bundle; a band is written as long as it is given."""
    os.makedirs(os.path.join(folder, "bands"))
    plist = {"CFBundleInfoDictionaryVersion": "6.0",
             "band-size": band, "bundle-backingstore-version": 1,
             "diskimage-bundle-type": "com.apple.diskimage.sparsebundle",
             "size": disk_size}
    plist.update(info or {})
    for name in ("Info.plist", "Info.bckup"):
        with open(os.path.join(folder, name), "wb") as fh:
            plistlib.dump(plist, fh)
    with open(os.path.join(folder, "token"), "wb") as fh:
        fh.write(token)
    for number, data in bands.items():
        with open(os.path.join(folder, "bands", "%x" % number), "wb") as fh:
            fh.write(data)
    return folder


def android(chunks, block=4096, blocks=None, checksum=0, header=28,
            chunk_header=12):
    """`chunks` are (kind, blocks, bytes): the content of a stored chunk, the
    four bytes of a filled one, nothing for one left out. A CRC chunk with no
    bytes gets the right checksum."""
    out, disk, done = bytearray(), bytearray(), 0
    for kind, count, data in chunks:
        if kind == RAW:
            disk += data
        elif kind == FILL:
            disk += data * (count * block // 4)
        elif kind == DONT_CARE:
            disk += bytes(count * block)
        elif not data:
            data = struct.pack("<I", zlib.crc32(bytes(disk)) & 0xFFFFFFFF)
        done += count
        out += struct.pack("<HHII", kind, 0, count,
                           chunk_header + len(data)).ljust(chunk_header, b"\0")
        out += data
    head = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, header, chunk_header,
                       block, done if blocks is None else blocks, len(chunks),
                       checksum)
    return head.ljust(header, b"\0") + bytes(out), bytes(disk)


NEVER, WHOLE, DISCARDED, PARTLY = range(4)


def asif(disk_size, chunks, chunk=1 << 20, block=512, most=None, cut=0,
         behind=False):
    """`chunks` maps a chunk's index to (state, content, states of its
    sectors or None). The tables and maps lie before the content, in the order
    in which they are needed. `behind` leaves the newer directory second."""
    group = 4 * block
    span = 8 * (group + 1)
    per_table = chunk // span * group
    most = most or max(disk_size, 1 << 40)
    count = -(-most // (per_table * chunk))
    size = -(-(8 * (count + 1)) // 512) * 512
    starts = (512, 512 + size)
    free = -(-(512 + 2 * size) // chunk)
    body = {}
    directory = [0] * count
    tables = {}
    for number, (state, data, sectors) in chunks.items():
        t, inside = divmod(number, per_table)
        if t not in tables:
            tables[t] = bytearray(chunk)
            directory[t] = free
            free += 1
        g, i = divmod(inside, group)
        where = 0
        if state in (WHOLE, PARTLY):
            where = free
            free += 1
            body[where] = data
        struct.pack_into(">Q", tables[t], g * span + 8 * i,
                         state << 62 | where)
        if sectors is not None:
            at = g * span + 8 * group
            place = struct.unpack_from(">Q", tables[t], at)[0]
            if not place:
                place, free = free, free + 1
                struct.pack_into(">Q", tables[t], at, place)
                body[place] = bytearray(chunk)
            for s, value in enumerate(sectors):
                n = i * (chunk // block) + s
                body[place][n // 4] |= value << n % 4 * 2
    head = b"shdw" + struct.pack(">IIIQQ16sQQIHHQ", 1, 512, 0, *starts,
                                 b"I" * 16, disk_size // block, most // block,
                                 chunk, block, 0, 0)
    out = bytearray(free * chunk)
    out[:len(head)] = head
    real, old = starts if not behind else starts[::-1]
    struct.pack_into(">Q%dQ" % count, out, real, 9, *directory)
    struct.pack_into(">Q", out, old, 8)
    for t, table in tables.items():
        out[directory[t] * chunk:(directory[t] + 1) * chunk] = table
    for where, data in body.items():
        out[where * chunk:where * chunk + len(data)] = data
    return bytes(out[:len(out) - cut])
