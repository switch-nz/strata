"""Builds an Android "super" partition: liblp's metadata version 10.0 to 10.2.
`slots`: for each slot, [(name, attributes, [(sectors, sector or None for
zeros, device)])]."""
import hashlib
import struct

MOST = 4096
FIRST = 2048                            # the first sector partitions can use


def _sealed(raw, at):
    raw = bytearray(raw)
    raw[at:at + 32] = hashlib.sha256(bytes(raw)).digest()
    return bytes(raw)


def geometry(slots, most=MOST):
    return _sealed(struct.pack("<II32sIII", 0x616C4467, 52, b"", most, slots,
                               4096), 8).ljust(4096, b"\0")


def metadata(partitions, devices=(("super", 0),), minor=0):
    rows = [b"", b"", b"", b""]
    extents = 0
    for name, flags, parts in partitions:
        rows[0] += struct.pack("<36sIIII", name.encode(), flags, extents,
                               len(parts), 0)
        extents += len(parts)
        for sectors, at, device in parts:
            rows[1] += struct.pack("<QIQI", sectors, at is None, at or 0,
                                   device)
    rows[2] = struct.pack("<36sIQ", b"default", 0, 0)
    for name, flags in devices:
        rows[3] += struct.pack("<QIIQ36sI", FIRST, 1 << 20, 0, 1 << 30,
                               name.encode(), flags)
    body, tables = b"", b""
    for raw, width in zip(rows, (52, 24, 48, 64)):
        tables += struct.pack("<III", len(body), len(raw) // width, width)
        body += raw
    size = 256 if minor >= 2 else 128
    head = struct.pack("<IHHI32sI32s", 0x414C5030, 10, minor, size, b"",
                       len(body), hashlib.sha256(body).digest()) + tables
    return (_sealed(head.ljust(size, b"\0"), 12) + body).ljust(MOST, b"\0")


def build(slots, contents, sectors, devices=(("super", 0),), minor=0):
    """`contents`: {sector: bytes}."""
    out = bytearray(sectors * 512)
    records = geometry(len(slots)) * 2
    copies = b"".join(metadata(s, devices, minor) if s is not None else
                      bytes(MOST) for s in slots)
    records += copies * 2
    out[4096:4096 + len(records)] = records
    for at, raw in contents.items():
        out[at * 512:at * 512 + len(raw)] = raw
    return out
