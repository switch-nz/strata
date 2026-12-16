"""Small, valid PDB files built from scratch, for the PDB reader's tests.

The files hold what engine/pdbread.py reads from a kernel's PDB: the MSF
container, the information stream (GUID, age), a type stream with
structures, unions, field lists split by LF_INDEX, pointers, arrays,
bitfields and forward references, and a DBI stream whose public symbols
and section headers give symbol addresses.
"""

import struct
import uuid

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"

LF_MODIFIER = 0x1001
LF_POINTER = 0x1002
LF_FIELDLIST = 0x1203
LF_BITFIELD = 0x1205
LF_INDEX = 0x1404
LF_ARRAY = 0x1503
LF_STRUCTURE = 0x1505
LF_UNION = 0x1506
LF_ENUM = 0x1507
LF_ENUMERATE = 0x1502
LF_MEMBER = 0x150D
LF_NESTTYPE = 0x1510
LF_STMEMBER = 0x150E
FWDREF = 0x80

T_UCHAR = 0x20
T_USHORT = 0x21
T_ULONG = 0x22
T_UQUAD = 0x23
T_64PVOID = 0x603
T_32PVOID = 0x403
T_WCHAR = 0x71


def numeric(value):
    if 0 <= value < 0x8000:
        return struct.pack("<H", value)
    if value < 0x100000000:
        return struct.pack("<HI", 0x8004, value)
    return struct.pack("<HQ", 0x800A, value)


def pad4(data):
    n = -len(data) % 4
    return data + bytes(0xF0 | (n - i) for i in range(n))


class Types:
    """A type stream under construction; each add returns the index."""

    def __init__(self, cpp_members=True):
        self.records = []
        self.cpp_members = cpp_members

    def add(self, kind, body):
        rec = struct.pack("<H", kind) + body
        n = -(len(rec) + 2) % 4     # records end 4-aligned, length included
        self.records.append(rec + bytes(0xF0 | (n - i) for i in range(n)))
        return 0x1000 + len(self.records) - 1

    def pointer(self, target, size=8, old_style=False):
        """old_style: the size bits left clear, as Windows XP and Vista
        symbols have them; the pointer kind alone gives the size."""
        attr = (0x0C if size == 8 else 0x0A) | (0 if old_style
                                                 else size << 13)
        return self.add(LF_POINTER, struct.pack("<II", target, attr))

    def modifier(self, target, const=True):
        return self.add(LF_MODIFIER, struct.pack("<IH", target, 1 if const
                                                 else 2))

    def array(self, elem, size_bytes):
        return self.add(LF_ARRAY, struct.pack("<II", elem, T_UQUAD) +
                        numeric(size_bytes) + b"\0")

    def bitfield(self, base, position, length):
        return self.add(LF_BITFIELD, struct.pack("<IBB", base, length,
                                                 position))

    def fieldlist(self, members, more=None):
        """members: [(name, type index, offset)]; more: a further field
        list joined with LF_INDEX."""
        body = b""
        for name, ti, offset in members:
            body += pad4(struct.pack("<HHI", LF_MEMBER, 3, ti) +
                         numeric(offset) + name.encode() + b"\0")
        if self.cpp_members:    # C++ only: not fields, must be skipped
            body += pad4(struct.pack("<HHI", LF_NESTTYPE, 0, T_ULONG) +
                         b"Nested\0")
            body += pad4(struct.pack("<HHI", LF_STMEMBER, 3, T_ULONG) +
                         b"Static\0")
        if more is not None:
            body += struct.pack("<HHI", LF_INDEX, 0, more)
        return self.add(LF_FIELDLIST, body)

    def structure(self, name, fields, size, count=0, forward=False):
        prop = FWDREF if forward else 0
        return self.add(LF_STRUCTURE, struct.pack(
            "<HHIII", count, prop, 0 if forward else fields, 0, 0) +
            numeric(0 if forward else size) + name.encode() + b"\0")

    def union(self, name, fields, size):
        return self.add(LF_UNION, struct.pack("<HHI", 0, 0, fields) +
                        numeric(size) + name.encode() + b"\0")

    def enum(self, name, values):
        body = b""
        for vname, value in values:
            body += pad4(struct.pack("<HH", LF_ENUMERATE, 3) +
                         numeric(value) + vname.encode() + b"\0")
        fl = self.add(LF_FIELDLIST, body)
        return self.add(LF_ENUM, struct.pack("<HHII", len(values), 0,
                                             T_ULONG, fl) +
                        name.encode() + b"\0")

    def stream(self):
        records = b"".join(struct.pack("<H", len(r)) + r
                           for r in self.records)
        end = 0x1000 + len(self.records)
        header = struct.pack("<IIIII", 20040203, 56, 0x1000, end,
                             len(records))
        header += struct.pack("<HHIIiIiIiI", 0xFFFF, 0xFFFF, 4, 0x3FFFF,
                              0, 0, 0, 0, 0, 0)
        assert len(header) == 56
        return header + records


def publics(symbols):
    out = b""
    for name, seg, offset in symbols:
        out += pad_zero(struct.pack("<HIIH", 0x110E, 0, offset, seg) +
                        name.encode() + b"\0")
    return out


def pad_zero(rec):
    rec += b"\0" * (-(len(rec) + 2) % 4)
    return struct.pack("<H", len(rec)) + rec


def section_headers(rvas):
    out = b""
    for i, rva in enumerate(rvas):
        out += (b".sec%d" % i).ljust(8, b"\0") + struct.pack(
            "<IIIIIIHHI", 0x1000, rva, 0x1000, 0, 0, 0, 0, 0, 0x60000020)
    return out


def dbi(age, sym_stream, roles, machine=0x8664):
    """roles: {optional debug header slot: stream} (4 OMAP from source,
    5 section headers, 10 original section headers)."""
    dbg = struct.pack("<11H", *[roles.get(i, 0xFFFF) for i in range(11)])
    header = struct.pack("<iIIHHHHHHiiiiiIiiHHI", -1, 19990903, age,
                         0xFFFF, 0x8E00, 0xFFFF, 0, sym_stream, 0,
                         0, 0, 0, 0, 0, 0, len(dbg), 0, 0, machine, 0)
    assert len(header) == 64
    return header + dbg


def info(guid, age):
    return struct.pack("<III", 20000404, 0x5F000000, age) + guid.bytes_le \
        + struct.pack("<II", 0, 0)


def msf(streams, block_size=512):
    """An MSF 7.00 file holding `streams` (bytes or None for nil)."""
    bs = block_size
    blocks = [b"", b"\0" * bs, b"\0" * bs]   # superblock, two free maps
    directory = struct.pack("<I", len(streams))
    lists = b""
    for data in streams:
        if data is None:
            directory += struct.pack("<I", 0xFFFFFFFF)
            continue
        directory += struct.pack("<I", len(data))
        for i in range(0, len(data), bs):
            lists += struct.pack("<I", len(blocks))
            blocks.append(data[i:i + bs].ljust(bs, b"\0"))
    directory += lists
    dir_blocks = []
    for i in range(0, len(directory), bs):
        dir_blocks.append(len(blocks))
        blocks.append(directory[i:i + bs].ljust(bs, b"\0"))
    map_block = len(blocks)
    blocks.append(struct.pack("<%dI" % len(dir_blocks), *dir_blocks)
                  .ljust(bs, b"\0"))
    blocks[0] = (MSF_MAGIC + struct.pack("<6I", bs, 1, len(blocks),
                                         len(directory), 0, map_block)
                 ).ljust(bs, b"\0")
    return b"".join(blocks)


GUID = uuid.UUID("167fe94b-5641-c005-ac30-36212a01f8dc")


def kernel_pdb(guid=GUID, age=1, pointer=8, with_types=True,
               block_size=512, omap=False, decorated=False,
               cpp_members=True, split=True, duplicate=False):
    """A PDB shaped like a kernel's: _LIST_ENTRY, _UNICODE_STRING,
    _KPROCESS, _EPROCESS (field list split by LF_INDEX, a bitfield, an
    array, a union, a forward reference) and public symbols in two
    sections. Returns (bytes, expected) where expected records the offsets
    and symbol RVAs written."""
    t = Types(cpp_members)
    p = pointer
    le_fwd = t.structure("_LIST_ENTRY", 0, 0, forward=True)
    le_ptr = t.pointer(le_fwd, p)
    le_fl = t.fieldlist([("Flink", le_ptr, 0), ("Blink", le_ptr, p)])
    le = t.structure("_LIST_ENTRY", le_fl, 2 * p, 2)
    wptr = t.pointer(T_WCHAR, p, old_style=True)
    us_fl = t.fieldlist([("Length", T_USHORT, 0),
                         ("MaximumLength", T_USHORT, 2),
                         ("Buffer", wptr, p)])
    us = t.structure("_UNICODE_STRING", us_fl, 2 * p, 3)
    kp_fl = t.fieldlist([("DirectoryTableBase", T_UQUAD, 0x28),
                         ("ProcessListEntry", le, 0x30)])
    kp_size = 0x438
    kp = t.structure("_KPROCESS", kp_fl, kp_size, 2)
    uchar15 = t.array(T_UCHAR, 15)
    flags_bits = t.bitfield(T_ULONG, 3, 2)
    vptr = T_64PVOID if p == 8 else T_32PVOID
    u_fl = t.fieldlist([("Value", T_UQUAD, 0), ("Object", vptr, 0)])
    fast_ref = t.union("_EX_FAST_REF", u_fl, 8)
    if duplicate:       # a second, different layout under the same name
        t.union("_EX_FAST_REF", t.fieldlist([("Value", T_UQUAD, 0)]), 16)
        t.union("_EX_FAST_REF", u_fl, 8)        # and a repeat of the first
    state = t.enum("_STATE", [("Running", 2), ("Big", 0x9000)])
    cpid = t.modifier(vptr)
    ep_tail = t.fieldlist([("ImageFileName", uchar15, 0x5A8),
                           ("Flags", T_ULONG, 0x464),
                           ("BreakOnTermination", flags_bits, 0x464),
                           ("Token", fast_ref, 0x4B8),
                           ("State", state, 0x700),
                           ("Peb", cpid, 0x550)])
    ep_fl = t.fieldlist([("Pcb", kp, 0), ("UniqueProcessId", vptr, 0x440),
                         ("ActiveProcessLinks", le, 0x448),
                         ("CreateTime", T_UQUAD, 0x80000)],
                        more=ep_tail if split else None)
    if not split:       # one list: the tail is also its own (unused) list
        ep_fl = t.fieldlist([("Pcb", kp, 0),
                             ("UniqueProcessId", vptr, 0x440),
                             ("ActiveProcessLinks", le, 0x448),
                             ("CreateTime", T_UQUAD, 0x80000),
                             ("ImageFileName", uchar15, 0x5A8),
                             ("Flags", T_ULONG, 0x464),
                             ("BreakOnTermination", flags_bits, 0x464),
                             ("Token", fast_ref, 0x4B8),
                             ("State", state, 0x700), ("Peb", cpid, 0x550)])
    t.structure("_EPROCESS", ep_fl, 0x850, 10)
    sections = [0x1000, 0x200000]
    syms = [("PsActiveProcessHead", 2, 0x1C3E0),
            ("PsLoadedModuleList", 2, 0x2A4F0),
            ("NtBuildLab", 1, 0x40),
            ("KiSystemStartup", 1, 0x1234)]
    expected_syms = {n: sections[seg - 1] + off for n, seg, off in syms}
    if decorated:       # x86 names: _Name for data, _Name@N for stdcall
        syms = [("_" + n + ("@8" if n.startswith("Ki") else ""), seg, off)
                for n, seg, off in syms]
        expected_syms = {("_" + n + ("@8" if n.startswith("Ki") else "")): v
                         for n, v in expected_syms.items()}
    tpi = t.stream() if with_types else Types().stream()
    ipi = Types().stream()
    streams = [b"", info(guid, age), tpi, None, ipi, publics(syms),
               section_headers(sections)]
    roles = {5: 6}
    if omap:
        # The symbols are in the original layout: section 2 started at
        # 0x300000 there. Its first 0x20000 bytes moved to 0x200000; the
        # rest (PsLoadedModuleList) was dropped from the image.
        streams.append(section_headers([0x1000, 0x300000]))
        pairs = [(0x1000, 0x1000), (0x300000, 0x200000), (0x320000, 0)]
        streams.append(b"".join(struct.pack("<II", a, b) for a, b in pairs))
        roles = {5: 6, 10: 7, 4: 8}
        expected_syms = {n: v for n, v in expected_syms.items()
                         if "PsLoadedModuleList" not in n}
    streams[3] = dbi(age, 5, roles)
    data = msf(streams, block_size)
    expected = {
        "age": age,
        "symbols": expected_syms,
        "eprocess_size": 0x850,
    }
    return data, expected


def guid_text(guid=GUID):
    """The GUID as the symbol key writes it (first three fields little
    endian, as the CodeView record stores them)."""
    b = guid.bytes_le
    d1, d2, d3 = struct.unpack_from("<IHH", b)
    return "%08X%04X%04X%s" % (d1, d2, d3, b[8:].hex().upper())
