"""A small ISO 9660 disc, built from ECMA-119 and not from Strata's reader."""
import struct

S = 2048


def both(fmt, n):
    return struct.pack("<" + fmt, n) + struct.pack(">" + fmt, n)


def record(name, extent, size, flags=0, unit=0, gap=0, xar=0, use=b"",
           when=(126, 12, 25, 13, 0, 5, 52)):
    body = bytes([xar]) + both("I", extent) + both("I", size) + \
        struct.pack("6Bb", *when) + bytes([flags, unit, gap]) + \
        both("H", 1) + bytes([len(name)]) + name
    body += b"" if len(name) % 2 else b"\0"
    body += use
    body += b"\0" * (len(body) % 2 == 0)
    return bytes([len(body) + 1]) + body


def descriptor(kind, label, root, blocks, table=18, escape=b""):
    d = bytearray(S)
    d[0:7] = bytes([kind]) + b"CD001\1"
    d[40:72] = label.ljust(32, b"\0" if kind == 2 else b" ")
    d[80:88] = both("I", blocks)
    d[88:88 + len(escape)] = escape
    d[128:132] = both("H", S)
    d[132:140] = both("I", 10)
    d[140:144] = struct.pack("<I", table)
    d[156:190] = root
    d[813:830] = b"2026122513000500\x34"
    return bytes(d)


def folder(at, parent, records, sectors=1):
    out = record(b"\0", at, S * sectors, 2) + record(b"\1", parent,
                                                     S * sectors, 2)
    for r in records:
        if len(out) % S + len(r) > S:
            out += bytes(-len(out) % S)
        out += r
    return out.ljust(S * sectors, b"\0")


def disc(sectors, blocks):
    """`sectors` maps a sector number to what starts there."""
    out = bytearray(S * blocks)
    for at, data in sectors.items():
        out[at * S:at * S + len(data)] = data
    return bytes(out)


END = b"\xffCD001\1".ljust(S, b"\0")


def simple(records, extra=None, blocks=64, label=b"DISC", svd=None):
    """One tree whose root folder, at sector 20, holds `records`."""
    sectors = {16: descriptor(1, label, record(b"\0", 20, S, 2), blocks),
               17: svd or END, 18: END, 20: folder(20, 20, records)}
    sectors.update(extra or {})
    return disc(sectors, blocks)
