"""Build small Windows dynamic disks, for the tests of engine/ldm.py. The
structures follow what Windows writes on MBR disks; tests/crosscheck_ldm.py
compares Strata with Linux and libldm on disks that Windows made."""

import struct
import uuid

SECTOR = 512
START = 63                          # where the space for volumes starts
CONFIG = 64                         # sectors of the database, not 2048
VBLK = 128
SIMPLE, STRIPED, SPANNED, RAID5 = 2, 1, 2, 3

GROUP = str(uuid.UUID(int=0xABC))


def guid(n):
    return str(uuid.UUID(int=0x1000 + n))


def num(v):
    raw = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    return bytes([len(raw)]) + raw


def text(s):
    return bytes([len(s)]) + s.encode("latin-1")


def record(kind, revision, flags, body, status=0):
    return struct.pack(">HBBI", status, flags, revision << 4 | kind,
                       len(body)) + body


def volume(oid, name, components, size, hint="", status=0, revision=5,
           raid5=False):
    body = num(oid) + text(name) + text("raid5" if raid5 else "gen") \
        + text("") + b"ACTIVE".ljust(14, b"\0") \
        + bytes([4 if raid5 else 3, 0, 1]) + bytes(3) + b"\0" \
        + num(components) + bytes(16) + num(size) + bytes(4) + b"\x07" \
        + uuid.UUID(int=oid).bytes + (text(hint) if hint else b"")
    return record(1, revision, 2 if hint else 0, body, status)


def component(oid, parent, layout, parts, chunk=0):
    body = num(oid) + text("c%d" % oid) + text("ACTIVE") + bytes([layout]) \
        + bytes(4) + num(parts) + bytes(16) + num(parent) + b"\0"
    if chunk:
        body += num(chunk) + num(parts)
    return record(2, 3, 0x10 if chunk else 0, body)


def partition(oid, parent, disk, start, size, within=0, column=0):
    body = num(oid) + text("p%d" % oid) + bytes(12) \
        + struct.pack(">QQ", start, within) + num(size) + num(parent) \
        + num(disk) + (num(column) if column else b"")
    return record(3, 3, 8 if column else 0, body)


def disk(oid, name, n, revision=3):
    body = num(oid) + text(name)
    body += text(guid(n)) + text("") if revision == 3 else \
        uuid.UUID(guid(n)).bytes
    return record(4, revision, 0, body)


def database(records, sequence=5, pending=None, counts=None):
    out = bytearray(CONFIG * SECTOR)
    toc = bytearray(SECTOR)
    toc[:12] = b"TOCBLOCK" + struct.pack(">I", 1)
    for at, name, start, size in ((36, b"config", 4, CONFIG - 8),
                                  (70, b"log", CONFIG - 4, 2)):
        toc[at:at + 8] = name.ljust(8, b"\0")
        struct.pack_into(">QQ", toc, at + 10, start, size)
    for at in (1, 2, CONFIG - 3, CONFIG - 2):
        out[at * SECTOR:(at + 1) * SECTOR] = toc
    blocks, n = [], 0
    for r in records:
        room = VBLK - 16
        pieces = [r[i:i + room] for i in range(0, len(r), room)]
        n += 1
        for i, p in enumerate(pieces):
            blocks.append(b"VBLK" + struct.pack(
                ">IIHH", len(blocks) + 4, n, i, len(pieces))
                + p.ljust(room, b"\0"))
    if counts is None:
        kinds = [r[3] & 15 for r in records if r[:2] != b"\0\x02"]
        counts = [kinds.count(k) for k in (1, 2, 3, 4)]
    head = bytearray(SECTOR)
    head[:22] = b"VMDB" + struct.pack(">IIIHHH", len(blocks) + 4, VBLK,
                                      SECTOR, 1, 4, 10)
    head[22:53] = b"PC-Dg0".ljust(31, b"\0")
    head[53:117] = GROUP.encode().ljust(64, b"\0")
    struct.pack_into(">QQ", head, 117, sequence,
                     sequence if pending is None else pending)
    struct.pack_into(">4I", head, 133, *counts)
    out[4 * SECTOR:5 * SECTOR] = head
    body = b"".join(blocks)
    out[5 * SECTOR:5 * SECTOR + len(body)] = body
    return bytes(out)


def private_header(n, space):
    h = bytearray(SECTOR)
    h[:16] = b"PRIVHEAD" + bytes(4) + struct.pack(">HH", 2, 11)
    h[48:112] = guid(n).encode().ljust(64, b"\0")
    h[176:240] = GROUP.encode().ljust(64, b"\0")
    h[240:272] = b"PC-Dg0".ljust(32, b"\0")
    struct.pack_into(">QQQQ", h, 0x11B, START, space, START + space, CONFIG)
    return bytes(h)


def make(n, data, config, space=256):
    """The disk with the identifier guid(n): `data` is {sector: bytes}, from
    where the space for volumes starts."""
    out = bytearray((START + space + CONFIG) * SECTOR)
    struct.pack_into("<8B2I", out, 446, 0, 1, 1, 0, 0x42, 1, 1, 1, START,
                     space)
    out[510:512] = b"\x55\xAA"
    head = private_header(n, space)
    out[6 * SECTOR:7 * SECTOR] = head
    for at, got in data.items():
        at = (START + at) * SECTOR
        out[at:at + len(got)] = got
    out[(START + space) * SECTOR:] = config
    out[-SECTOR:] = head
    return bytes(out)
