"""Build members of Linux RAID sets, for the tests of engine/mdraid.py. The
structures follow what Linux's md writes; tests/crosscheck_md.py compares
Strata with that."""

import struct

SECTOR = 512
DATA = 64 * SECTOR                  # where a version 1 member's data starts
CHUNK = 4096


def total(d, order="<"):
    n = sum(struct.unpack("%s%dI" % (order, len(d) // 4), bytes(d)))
    return (n & 0xFFFFFFFF) + (n >> 32) & 0xFFFFFFFF


def member(data, role, devices, level=1, minor=2, layout=0, chunk=CHUNK,
           events=9, features=0, recovered=0, name=b"nas:data", uuid=b"U" * 16,
           used=None, roles=None, size=None):
    """A member with a version 1 superblock whose share of the set's data is
    `data`. `role` can be 0xffff (spare) or 0xfffe (faulty)."""
    length = size or max(256 * SECTOR, DATA + len(data) + 16 * SECTOR)
    out = bytearray(length)
    at = {2: 8, 1: 0, 0: (length // SECTOR - 16) & ~7}[minor]
    start = DATA if minor else 0
    out[start:start + len(data)] = data
    roles = roles or [role]
    sb = bytearray(256 + 2 * 128)
    struct.pack_into("<4I16s32s", sb, 0, 0xA92B4EFC, 1, features, 0, uuid,
                     name)
    struct.pack_into("<Q", sb, 64, 1700000000)
    struct.pack_into("<iIQ2I", sb, 72, level, layout,
                     (len(data) if used is None else used) // SECTOR,
                     chunk // SECTOR if level != 1 else 0, devices)
    struct.pack_into("<4Q", sb, 128, start // SECTOR, len(data) // SECTOR, at,
                     recovered // SECTOR)
    struct.pack_into("<2Q", sb, 192, 1700000100, events)
    struct.pack_into("<I", sb, 220, 128)
    sb[256:] = b"\xFF" * 256
    struct.pack_into("<%dH" % len(roles), sb, 256, *roles)
    struct.pack_into("<I", sb, 216, total(sb))
    out[at * SECTOR:at * SECTOR + len(sb)] = sb
    return bytes(out)


def member_090(data, role, devices, level=5, layout=2, order="<", events=9,
               state=6):
    """A member with a version 0.90 superblock, written by a machine of byte
    order `order`."""
    length = (len(data) + 0xFFFF & ~0xFFFF) + 0x10000
    w = [0] * 1024
    w[0:3] = 0xA92B4EFC, 0, 90
    w[5], w[13], w[14], w[15] = 1, 2, 3, 4
    w[7:9] = level, len(data) // 1024 if level else 0
    w[10] = devices
    w[32] = 1700000100
    w[39 if order == "<" else 40] = events
    w[64:66] = layout, CHUNK
    w[992:997] = role, 8, 1, role, state
    w[38] = total(struct.pack(order + "1024I", *w), order)
    out = bytearray(length)
    out[:len(data)] = data
    out[length - 0x10000:length - 0x10000 + 4096] = struct.pack(
        order + "1024I", *w)
    return bytes(out)
