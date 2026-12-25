"""Build synthetic Apple disk images (UDIF) in memory.

The layout follows the published description of the format: the data fork
holds each chunk's payload one after another; an XML property list holds a
"blkx" entry per partition, each a "mish" table of chunks; a 512-byte "koly"
trailer, big-endian throughout, ends the file and points at the plist.
Compressed chunks come from the standard library (zlib, bz2, lzma) except
LZFSE, for which a stream of one LZVN block is written (valid LZFSE) unless
real encoder output is supplied."""

import bz2
import lzma
import plistlib
import struct
import zlib

import imagebuild_decmpfs as dc

SECTOR = 512
ZERO, RAW, IGNORE, ADC, ZLIB, BZIP2, LZFSE, LZMA = (
    0, 1, 2, 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008)


def lzfse_stream(data):
    """A valid LZFSE stream holding `data` as one LZVN block."""
    payload = dc.lzvn_literals(data)
    return (b"bvxn" + struct.pack("<II", len(data), len(payload)) + payload
            + b"bvx$")


def adc_stream(data):
    """ADC with all three of its commands: plain bytes, and near and far
    copies where the text repeats."""
    out, plain, at, seen = bytearray(), bytearray(), 0, {}

    def flush():
        for i in range(0, len(plain), 128):
            piece = plain[i:i + 128]
            out.append(0x80 | len(piece) - 1)
            out.extend(piece)
        plain.clear()

    while at < len(data):
        key = data[at:at + 4]
        back = at - seen.get(key, at)
        n = 0
        if 0 < back <= 0x10000 and len(key) == 4:
            most = 18 if back <= 0x400 else 67
            while n < most and at + n < len(data) \
                    and data[at + n] == data[at + n - back]:
                n += 1
        if n >= 4:
            flush()
            if back <= 0x400:
                out += bytes(((n - 3) << 2 | (back - 1) >> 8,
                              (back - 1) & 0xFF))
            else:
                out += bytes((0x40 | n - 4,)) + struct.pack(">H", back - 1)
        else:
            n = 1
            plain.append(data[at])
        seen[key] = at
        at += n
    flush()
    return bytes(out)


def pack(kind, data):
    if kind == RAW:
        return data
    if kind in (ZERO, IGNORE):
        return b""
    if kind == ZLIB:
        return zlib.compress(data)
    if kind == BZIP2:
        return bz2.compress(data)
    if kind == LZMA:
        return lzma.compress(data)
    if kind == LZFSE:
        return lzfse_stream(data)
    if kind == ADC:
        return adc_stream(data)
    return b"\x00" * 8                      # anything else: junk


def mish(first, sectors, chunks, base=0, crc=0):
    """The block table; `chunks` are (type, sector, sectors, offset, length)
    with the sector counted from `first`."""
    head = b"mish" + struct.pack(">IQQQII", 1, first, sectors, base, 2056,
                                 len(chunks) + 1)
    head += bytes(24) + struct.pack(">III", 2, 32, crc) + bytes(124)
    head += struct.pack(">I", len(chunks) + 1)
    body = b"".join(struct.pack(">IIQQQQ", k, 0, s, n, o, l)
                    for k, s, n, o, l in chunks)
    body += struct.pack(">IIQQQQ", 0xFFFFFFFF, 0, sectors, 0, 0, 0)
    return head + body


def build(parts, chunk_sectors=8, kinds=(ZLIB, BZIP2, LZMA, RAW, LZFSE),
          total_sectors=None, trailer_fixups=None, plist_fixups=None,
          prefix=b"", segments=1):
    """The image bytes. `parts` is [(name, first sector, data)]; each becomes
    one blkx table of chunks of `chunk_sectors`, cycling through `kinds`
    (an all-zero chunk is stored as a zero-fill chunk)."""
    fork = bytearray(prefix)
    entries = []
    end = 0
    n = 0
    for name, first, data in parts:
        assert len(data) % SECTOR == 0
        chunks, crc = [], 0
        step = chunk_sectors * SECTOR
        for i in range(0, len(data), step):
            piece = data[i:i + step]
            sectors = len(piece) // SECTOR
            kind = ZERO if not any(piece) else kinds[n % len(kinds)]
            n += 1
            if kind != IGNORE:
                crc = zlib.crc32(piece, crc)
            payload = pack(kind, piece)
            chunks.append((kind, i // SECTOR, sectors, len(fork),
                           len(payload)))
            fork += payload
        end = max(end, first + len(data) // SECTOR)
        entries.append({"Attributes": "0x0050", "CFName": name,
                        "Data": mish(first, len(data) // SECTOR, chunks,
                                     crc=crc & 0xFFFFFFFF),
                        "ID": str(len(entries) - 1), "Name": name})
    plist = {"resource-fork": {"blkx": entries, "plst": []}}
    if plist_fixups:
        plist_fixups(plist)
    xml = plistlib.dumps(plist)
    trailer = bytearray(512)
    trailer[:4] = b"koly"
    struct.pack_into(">II", trailer, 4, 4, 512)
    struct.pack_into(">IQQQQQII", trailer, 12, 1, 0, len(prefix),
                     len(fork) - len(prefix), 0, 0, 1, segments)
    struct.pack_into(">QQ", trailer, 216, len(fork), len(xml))
    struct.pack_into(">IQ", trailer, 488, 1, total_sectors or end)
    if trailer_fixups:
        trailer_fixups(trailer)
    return bytes(fork) + xml + bytes(trailer)


def split(image, count, ident=b"0123456789abcdef"):
    """The same image in `count` files, as `hdiutil segment` leaves it: each
    holds a piece of the data fork and a trailer, the first the tables."""
    tail = bytearray(image[-512:])
    fork_len = struct.unpack_from(">Q", tail, 32)[0]
    xml_off, xml_len = struct.unpack_from(">QQ", tail, 216)
    xml = image[xml_off:xml_off + xml_len]
    size, out, at = fork_len // count + 1, [], 0
    for i in range(count):
        piece = image[at:min(at + size, fork_len)]
        struct.pack_into(">QQQ", tail, 16, at, 0, len(piece))
        struct.pack_into(">II", tail, 56, i + 1, count)
        tail[64:80] = ident
        own = xml if i == 0 else b""
        struct.pack_into(">QQ", tail, 216, len(piece) if own else 0, len(own))
        out.append(piece + own + bytes(tail))
        at += len(piece)
    return out
