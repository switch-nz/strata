"""Small UDF volumes, built from ECMA-167 and the OSTA UDF specification and
not from Strata's reader. The partition starts at block 300."""
import binascii
import struct

S = 2048
START = 300                     # the partition's first block
STAMP = struct.pack("<Hh8B", 0x1000 | 780, 2026, 12, 25, 13, 0, 5, 0, 0, 0)


def tagged(kind, at, body, size=S):
    crc = binascii.crc_hqx(body, 0)
    head = bytearray(struct.pack("<HHBBHHHI", kind, 3, 0, 0, 1, crc,
                                 len(body), at))
    head[4] = sum(head) & 0xFF
    out = bytes(head) + body
    return out.ljust(size, b"\0") if size else out


def long_ad(length, block, part=0, kind=0):
    return struct.pack("<IIH6x", length | kind << 30, block, part)


def short_ad(length, block, kind=0):
    return struct.pack("<II", length | kind << 30, block)


def regid(name):
    return b"\0" + name.ljust(23, b"\0") + bytes(8)


def name(text):
    try:
        return b"\x08" + text.encode("latin-1")
    except UnicodeEncodeError:
        return b"\x10" + text.encode("utf-16-be")


def ident(text, block, part=0, flags=0, at=0):
    raw = name(text) if text else b""
    body = struct.pack("<HBB", 1, flags, len(raw)) + long_ad(
        S, block, part) + b"\0\0" + raw
    body += bytes(-(16 + len(body)) % 4)
    return tagged(257, at, body, 0)


def entry(at, kind, size, area, form=3, strategy=4, extended=True, links=1,
          streams=None):
    icb = struct.pack("<IHHHBB6xH", 0, strategy, 0, 1, 0, kind, form)
    body = icb + struct.pack("<IIIHBBI", 0, 0, 0x1084, links, 0, 0, 0) + \
        struct.pack("<Q", size)
    if extended:
        body += struct.pack("<QQ", size, 0) + STAMP * 4 + struct.pack(
            "<I4x", 1) + bytes(16) + (streams or bytes(16)) + \
            regid(b"*test") + struct.pack("<QII", 16, 0, len(area))
    else:
        body += struct.pack("<Q", 0) + STAMP * 3 + struct.pack(
            "<I", 1) + bytes(16) + regid(b"*test") + struct.pack(
                "<QII", 16, 0, len(area))
    return tagged(266 if extended else 261, at, body + area)


def volume(blocks, maps=None, count=None, file_set=(0, 0), root=(1, 0),
           size=400, label="Test volume", reserve_only=False, extra=None):
    """`blocks` maps a block of the partition to its content."""
    maps = maps or [struct.pack("<BBHH", 1, 6, 1, 0)]
    out = bytearray(S * (START + size + 1))

    def put(at, data):
        out[at * S:at * S + len(data)] = data
    for n, mark in enumerate((b"BEA01", b"NSR03", b"TEA01")):
        put(16 + n, b"\0" + mark + b"\1")
    dstring = name(label).ljust(127, b"\0") + bytes([len(label) + 1])
    logical = struct.pack("<I", 1) + bytes(64) + dstring + struct.pack(
        "<I", S) + b"\0*OSTA UDF Compliant\0\0\0\0" + struct.pack(
        "<H6x", 0x250) + long_ad(S, *file_set) + struct.pack(
        "<II", sum(map(len, maps)), len(maps)) + regid(b"*test") + \
        bytes(128) + bytes(8) + b"".join(maps)
    part = struct.pack("<IHH", 2, 1, 0) + regid(b"+NSR03") + bytes(128) + \
        struct.pack("<III", 1, START, size) + bytes(300)
    for at in (32, 64):
        if at == 32 and reserve_only:
            continue
        put(at, tagged(6, at, logical))
        put(at + 1, tagged(5, at + 1, part))
        put(at + 2, tagged(8, at + 2, bytes(496)))
    for at in (256, START + size):
        put(at, tagged(2, at, struct.pack("<IIII", 16 * S, 32, 16 * S, 64) +
                       bytes(480)))
    for at, data in blocks.items():
        put(START + at, data)
    for at, data in (extra or {}).items():
        put(at, data)
    return bytes(out)


def file_set(at, root, part=0):
    return tagged(256, at, bytes(400 - 16) + long_ad(S, root, part) +
                  bytes(96))
