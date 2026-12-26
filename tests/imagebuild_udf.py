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
           size=400, label="Test volume", reserve_only=False, extra=None,
           primary=False):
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
        if primary:                 # Linux asks for one
            put(at + 2, tagged(1, at + 2, struct.pack("<II", 3, 0) + name(
                label).ljust(31, b"\0") + bytes([len(label) + 1]) +
                struct.pack("<HHHHII", 1, 1, 2, 2, 1, 1) + name(
                    "0123456789ABCDEF" + label).ljust(127, b"\0") + bytes(
                        [len(label) + 17]) + bytes(128 + 16) +
                regid(b"*test") + STAMP + regid(b"*test") + bytes(92)))
        put(at + 2 + primary, tagged(8, at + 2 + primary,
                                         bytes(496)))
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


def virtual(revision):
    return struct.pack("<BB2x", 2, 64) + regid(b"*UDF Virtual Partition")[
        :24] + struct.pack("<H6x", revision) + struct.pack(
            "<HH", 1, 0) + bytes(24)


def session_time(n):
    return struct.pack("<Hh8B", 0x1000, 2026, 3, n + 1, 10, 20, 30, 0, 0, 0)


def written_once(states, old_form=False, label="Written once"):
    """A disc written in parts: `states` are the trees it held after each, {name:
    bytes, or a dict for a folder}. What is the same object in two of them is
    not written again. Returns the image and the block of each table."""
    blocks, table, known, tables = {}, [0, 1], {}, []
    cursor = 0
    now = STAMP

    def put(data):
        nonlocal cursor
        at = cursor
        for i in range(0, max(len(data), 1), S):
            blocks[cursor] = data[i:i + S].ljust(S, b"\0")
            cursor += 1
        return at

    def stamped(n, *args, **how):
        """A file entry for virtual block `n`, with the session's time."""
        return _timed(n, args, how, now)

    def place(n, raw):
        while len(table) <= n:
            table.append(0xFFFFFFFF)
        table[n] = put(raw)

    def write(tree, n, up, where):
        rows = ident("", up, 1, 10)
        for name_, what in tree.items():
            path = where + "/" + name_
            if path not in known:
                known[path] = [len(table), None, isinstance(what, dict)]
                table.append(0xFFFFFFFF)
            child, was, _dir = known[path]
            if isinstance(what, dict):
                write(what, child, n, path)
            elif was is not what:
                at = put(what) if what else 0
                place(child, stamped(child, 5, len(what), long_ad(
                    len(what), at) if what else b"", form=1))
                known[path][1] = what
            rows += ident(name_, child, 1, 2 if isinstance(what, dict) else 0)
        if known.get(where + "/", [0, None])[1] != rows:
            known[where + "/"] = [n, rows, True]
            at = put(rows)
            place(n, stamped(n, 4, len(rows), long_ad(len(rows), at),
                             form=1))

    place(0, file_set(0, 1, 1))
    for n, tree in enumerate(states):
        now = session_time(n)
        write(tree, 1, 1, "")
        back = tables[-1] if tables else 0xFFFFFFFF
        body = struct.pack("<%dI" % len(table), *table)
        if old_form:
            body += regid(b"*UDF Virtual Alloc Tbl") + struct.pack("<I", back)
        else:
            body = struct.pack("<HH", 152, 0) + name(label).ljust(
                127, b"\0") + bytes([len(label) + 1]) + struct.pack(
                "<IIIHHHH", back, 1, 1, 0x150, 0x201, 0x201, 0) + body
        at = put(body)
        tables.append(cursor)
        put(stamped(cursor, 0 if old_form else 248, len(body),
                    long_ad(len(body), at), form=1,
                    extended=not old_form))
        # The next session starts further on.
        cursor += 150
    size = tables[-1] + 1
    return volume(blocks, [struct.pack("<BBHH", 1, 6, 1, 0),
                           virtual(0x150 if old_form else 0x201)],
                  file_set=(0, 1), size=size, label=label,
                  primary=True), tables


def _timed(n, args, how, stamp):
    global STAMP
    was, STAMP = STAMP, stamp
    try:
        return entry(n, *args, **how)
    finally:
        STAMP = was
