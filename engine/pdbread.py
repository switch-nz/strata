"""Program database (PDB) files: the structure layouts and global symbol
addresses a Windows kernel's symbols record, read with the standard
library only.

This is what lets Strata read a kernel's structures without a dependency
(docs/ROADMAP.md, Memory): the offset table shipped with Strata is
generated from Microsoft's public symbols with this reader, and an examiner
whose kernel build is not in the table can give Strata that build's PDB,
which is read here, locally.

Only what that needs is read:

  * the multi-stream file (MSF 7.0) container: superblock, stream
    directory, streams as lists of blocks;
  * the PDB information stream (1): GUID and age, which must match the
    kernel in memory exactly, or the file is refused;
  * the type stream (TPI, 2): structures, unions, their field lists,
    pointers, arrays, bitfields, modifiers and enums;
  * the debug information stream (DBI, 3): where the symbol records and the
    section headers are, and from those the public symbols' addresses
    relative to the image base.

Every count and offset is checked against the stream it comes from, so a
damaged or hostile file is refused with a reason, never read past.
"""

import bisect
import struct

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"

MAX_STREAM = 512 << 20
MAX_STREAMS = 1 << 16

# Leaf kinds (CodeView type records).
LF_MODIFIER = 0x1001
LF_POINTER = 0x1002
LF_PROCEDURE = 0x1008
LF_MFUNCTION = 0x1009
LF_ARGLIST = 0x1201
LF_FIELDLIST = 0x1203
LF_BITFIELD = 0x1205
LF_METHODLIST = 0x1206
LF_BCLASS = 0x1400
LF_VBCLASS = 0x1401
LF_IVBCLASS = 0x1402
LF_INDEX = 0x1404
LF_VFUNCTAB = 0x1409
LF_ENUMERATE = 0x1502
LF_ARRAY = 0x1503
LF_CLASS = 0x1504
LF_STRUCTURE = 0x1505
LF_UNION = 0x1506
LF_ENUM = 0x1507
LF_MEMBER = 0x150D
LF_STMEMBER = 0x150E
LF_METHOD = 0x150F
LF_NESTTYPE = 0x1510
LF_ONEMETHOD = 0x1511
LF_INTERFACE = 0x1519

FWDREF = 0x80
HAS_UNIQUE_NAME = 0x200

S_PUB32 = 0x110E

# Built-in type indexes below 0x1000: (name, size in bytes).
BASE_TYPES = {
    0x03: ("void", 0), 0x08: ("HRESULT", 4),
    0x10: ("char", 1), 0x20: ("unsigned char", 1), 0x68: ("signed char", 1),
    0x70: ("char", 1), 0x71: ("wchar_t", 2), 0x7A: ("char16_t", 2),
    0x7B: ("char32_t", 4),
    0x11: ("short", 2), 0x21: ("unsigned short", 2),
    0x72: ("short", 2), 0x73: ("unsigned short", 2),
    0x12: ("long", 4), 0x22: ("unsigned long", 4),
    0x74: ("int", 4), 0x75: ("unsigned int", 4),
    0x13: ("long long", 8), 0x23: ("unsigned long long", 8),
    0x76: ("long long", 8), 0x77: ("unsigned long long", 8),
    0x40: ("float", 4), 0x41: ("double", 8),
    0x30: ("bool", 1), 0x31: ("bool", 2), 0x32: ("bool", 4),
    0x33: ("bool", 8),
}


class PdbError(Exception):

    def __init__(self, message, advice=""):
        super().__init__(message)
        self.message = message
        self.advice = advice


def _checked(fn):
    """A damaged record that runs out of bytes is refused as a PdbError,
    not left to surface as struct.error or IndexError."""
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (struct.error, IndexError, KeyError, RecursionError):
            raise PdbError("The PDB is damaged: a record ends early or "
                           "points outside its stream.",
                           "Obtain a complete copy of the PDB.")
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


def _numeric(data, pos):
    """(value, next position) of a CodeView numeric leaf."""
    if pos + 2 > len(data):
        raise PdbError("A type record ends inside a number.")
    v = struct.unpack_from("<H", data, pos)[0]
    if v < 0x8000:
        return v, pos + 2
    sizes = {0x8000: "<b", 0x8001: "<h", 0x8002: "<H", 0x8003: "<i",
             0x8004: "<I", 0x8009: "<q", 0x800A: "<Q"}
    fmt = sizes.get(v)
    if fmt is None:
        raise PdbError("A type record holds an unsupported number kind "
                       "0x%X." % v)
    n = struct.calcsize(fmt)
    if pos + 2 + n > len(data):
        raise PdbError("A type record ends inside a number.")
    return struct.unpack_from(fmt, data, pos + 2)[0], pos + 2 + n


def _cstr(data, pos):
    end = data.find(b"\0", pos)
    if end < 0:
        end = len(data)
    return data[pos:end].decode("utf-8", "replace"), end + 1


class Msf:
    """The multi-stream file container: streams by number."""

    @_checked
    def __init__(self, data):
        if not data.startswith(MSF_MAGIC):
            raise PdbError("Not a PDB (MSF 7.00) file.",
                           "Give the .pdb file itself, as the symbol server "
                           "or the debugging tools store it.")
        self.data = data
        bs, _fpm, nblocks, dir_bytes, _u, map_addr = struct.unpack_from(
            "<6I", data, 32)
        if bs not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            raise PdbError("The PDB's block size (%d) is not one MSF uses."
                           % bs)
        if nblocks * bs > len(data) + bs:
            raise PdbError("The PDB says it has %d blocks; the file holds "
                           "%d. It is truncated." % (nblocks,
                                                     len(data) // bs),
                           "Obtain a complete copy of the PDB.")
        self.bs = bs
        self.nblocks = nblocks
        n_dir_blocks = -(-dir_bytes // bs)
        dir_map = self._block(map_addr)[:4 * n_dir_blocks]
        if len(dir_map) < 4 * n_dir_blocks:
            raise PdbError("The PDB's stream directory map is cut short.")
        blocks = struct.unpack("<%dI" % n_dir_blocks, dir_map)
        directory = b"".join(self._block(b) for b in blocks)[:dir_bytes]
        if len(directory) < 4:
            raise PdbError("The PDB's stream directory is empty.")
        count = struct.unpack_from("<I", directory)[0]
        if count > MAX_STREAMS or 4 + 4 * count > len(directory):
            raise PdbError("The PDB's stream directory is damaged.")
        sizes = struct.unpack_from("<%dI" % count, directory, 4)
        pos = 4 + 4 * count
        self.streams = []
        for size in sizes:
            if size == 0xFFFFFFFF:
                self.streams.append(None)
                continue
            # Every block belongs to one stream, so none is bigger than the
            # file; one that says so repeats blocks.
            if size > min(MAX_STREAM, len(data)):
                raise PdbError("A PDB stream claims %d bytes, more than the "
                               "file holds." % size)
            n = -(-size // bs)
            if pos + 4 * n > len(directory):
                raise PdbError("The PDB's stream directory is cut short.")
            self.streams.append((size, struct.unpack_from(
                "<%dI" % n, directory, pos)))
            pos += 4 * n

    def _block(self, number):
        if number >= self.nblocks:
            raise PdbError("A PDB stream points at block %d, past the end "
                           "of the file." % number)
        return self.data[number * self.bs:(number + 1) * self.bs]

    def stream(self, index):
        if index >= len(self.streams) or self.streams[index] is None:
            return b""
        size, blocks = self.streams[index]
        return b"".join(self._block(b) for b in blocks)[:size]


class Pdb:
    """A parsed PDB: identity, types, public symbols."""

    @_checked
    def __init__(self, data):
        self.msf = Msf(data)
        info = self.msf.stream(1)
        if len(info) < 28:
            raise PdbError("The PDB has no information stream.")
        _ver, _sig, self.age = struct.unpack_from("<III", info)
        raw = info[12:28]
        d1, d2, d3 = struct.unpack_from("<IHH", raw)
        self.guid = "%08X%04X%04X%s" % (d1, d2, d3, raw[8:].hex().upper())
        self._types = None
        self._by_name = None
        self._symbols = None

    # The age in the PDB information stream is the PDB's own; the DBI
    # stream carries the age the image's debug record names.
    @property
    @_checked
    def dbi_age(self):
        dbi = self.msf.stream(3)
        if len(dbi) < 12:
            return self.age
        return struct.unpack_from("<I", dbi, 8)[0]

    def key(self, name):
        return "%s/%s%X" % (name.lower(), self.guid, self.dbi_age)

    # --- types ----------------------------------------------------------------

    def _load_types(self):
        tpi = self.msf.stream(2)
        if len(tpi) < 56:
            raise PdbError("The PDB has no type stream.")
        _ver, header, begin, end, nbytes = struct.unpack_from("<5I", tpi)
        if header > len(tpi) or header + nbytes > len(tpi) or end < begin:
            raise PdbError("The PDB's type stream header is damaged.")
        records = {}
        pos, ti = header, begin
        stop = header + nbytes
        while pos + 4 <= stop and ti < end:
            length, kind = struct.unpack_from("<HH", tpi, pos)
            if length < 2 or pos + 2 + length > stop:
                raise PdbError("Type record 0x%X runs past the type stream."
                               % ti)
            records[ti] = (kind, tpi[pos + 4:pos + 2 + length])
            pos += 2 + length
            ti += 1
        self._types = records
        by_name = {}
        every = {}
        for ti, (kind, body) in records.items():
            if kind in (LF_STRUCTURE, LF_CLASS, LF_UNION, LF_INTERFACE):
                try:
                    rec = self._composite(kind, body)
                except PdbError:
                    continue
                if rec["prop"] & FWDREF:
                    by_name.setdefault(rec["name"], None)
                    continue
                every.setdefault(rec["name"], []).append(ti)
                if by_name.get(rec["name"]) is None:
                    by_name[rec["name"]] = ti
        self._by_name = by_name
        self._every = every

    def _composite(self, kind, body):
        if kind == LF_UNION:
            count, prop, fields = struct.unpack_from("<HHI", body)
            size, pos = _numeric(body, 8)
        else:
            count, prop, fields, _derived, _vshape = struct.unpack_from(
                "<HHIII", body)
            size, pos = _numeric(body, 16)
        name, _ = _cstr(body, pos)
        return {"count": count, "prop": prop, "fields": fields,
                "size": size, "name": name,
                "union": kind == LF_UNION}

    @_checked
    def type_names(self):
        if self._types is None:
            self._load_types()
        return sorted(n for n, ti in self._by_name.items() if ti)

    def describe(self, ti, depth=0):
        """A short text for a type index, as Strata's table records it:
        "unsigned long", "pointer", "_LIST_ENTRY", "array[16] of unsigned
        char", "bitfield 0:1 of unsigned long"."""
        if ti < 0x1000:
            base = ti & 0xFF
            mode = (ti >> 8) & 0x7
            if mode:
                return "pointer"
            return BASE_TYPES.get(base, ("type 0x%X" % ti, 0))[0]
        if depth > 16:
            return "?"
        kind, body = self._types.get(ti, (None, b""))
        if kind in (LF_STRUCTURE, LF_CLASS, LF_UNION, LF_INTERFACE):
            return self._composite(kind, body)["name"]
        if kind == LF_POINTER:
            return "pointer"
        if kind == LF_MODIFIER:
            return self.describe(struct.unpack_from("<I", body)[0],
                                 depth + 1)
        if kind == LF_ARRAY:
            elem, _idx = struct.unpack_from("<II", body)
            size, _ = _numeric(body, 8)
            esize = self.size_of(elem)
            count = size // esize if esize else 0
            return "array[%d] of %s" % (count, self.describe(elem,
                                                              depth + 1))
        if kind == LF_BITFIELD:
            base, length, position = struct.unpack_from("<IBB", body)
            return "bitfield %d:%d of %s" % (position, length,
                                             self.describe(base, depth + 1))
        if kind == LF_ENUM:
            _c, _p, utype, _f = struct.unpack_from("<HHII", body)
            name, _ = _cstr(body, 12)
            return "enum %s" % name
        if kind in (LF_PROCEDURE, LF_MFUNCTION):
            return "function"
        return "type 0x%X" % ti

    def size_of(self, ti, depth=0):
        if ti < 0x1000:
            if (ti >> 8) & 0x7 == 4:
                return 4
            if (ti >> 8) & 0x7 == 6:
                return 8
            if (ti >> 8) & 0x7:
                return 4
            return BASE_TYPES.get(ti & 0xFF, ("", 0))[1]
        if depth > 16:
            return 0
        kind, body = self._types.get(ti, (None, b""))
        if kind in (LF_STRUCTURE, LF_CLASS, LF_UNION, LF_INTERFACE):
            rec = self._composite(kind, body)
            if rec["prop"] & FWDREF and self._by_name.get(rec["name"]):
                return self.size_of(self._by_name[rec["name"]], depth + 1)
            return rec["size"]
        if kind == LF_POINTER:
            attr = struct.unpack_from("<I", body, 4)[0]
            size = (attr >> 13) & 0x3F
            if size == 0:
                # Older compilers (Windows XP and Vista symbols) leave the
                # size bits clear; the pointer kind says it: 0x0A is a
                # 32-bit pointer, 0x0C a 64-bit one.
                size = {0x0A: 4, 0x0C: 8}.get(attr & 0x1F, 0)
            return size
        if kind == LF_MODIFIER:
            return self.size_of(struct.unpack_from("<I", body)[0], depth + 1)
        if kind == LF_ARRAY:
            return _numeric(body, 8)[0]
        if kind == LF_BITFIELD:
            return self.size_of(struct.unpack_from("<I", body)[0], depth + 1)
        if kind == LF_ENUM:
            return self.size_of(struct.unpack_from("<I", body, 4)[0],
                                depth + 1)
        return 0

    @_checked
    def struct(self, name):
        """{"size", "union", "fields": {name: {"offset", "type"}},
        "definitions"} for a structure or union by name, or None when the
        PDB has no complete definition of it. Base-class members and nested
        and static members are not fields. "definitions" counts the
        different layouts the PDB gives that name: a kernel's PDB can hold
        two (the Windows 10 build 19041 kernel's has two _KPRCB layouts),
        and a reader that picks one of them is guessing."""
        if self._types is None:
            self._load_types()
        ti = self._by_name.get(name)
        if not ti:
            return None
        out = self._struct_at(ti, name)
        out["definitions"] = len(self.definitions(name))
        return out

    @_checked
    def definitions(self, name):
        """Every distinct layout the PDB gives this name, in type order."""
        if self._types is None:
            self._load_types()
        seen = []
        for ti in self._every.get(name, []):
            d = self._struct_at(ti, name)
            if d not in seen:
                seen.append(d)
        return seen

    def _struct_at(self, ti, name):
        kind, body = self._types[ti]
        rec = self._composite(kind, body)
        fields = {}
        pending = [rec["fields"]]
        seen = set()
        while pending:
            fl = pending.pop()
            if fl in seen or fl not in self._types:
                continue
            seen.add(fl)
            k, data = self._types[fl]
            if k != LF_FIELDLIST:
                raise PdbError("%s's field list (0x%X) is not a field list."
                               % (name, fl))
            pending.extend(self._members(data, fields, name))
        return {"size": rec["size"], "union": rec["union"],
                "fields": fields}

    def _members(self, data, fields, owner):
        """Read a field list into `fields`; returns continuation lists."""
        more = []
        pos = 0
        while pos + 2 <= len(data):
            if data[pos] >= 0xF0:           # padding to a 4-byte boundary
                pos += data[pos] & 0x0F or 1
                continue
            kind = struct.unpack_from("<H", data, pos)[0]
            if kind == LF_MEMBER:
                _attr, ti = struct.unpack_from("<HI", data, pos + 2)
                offset, p = _numeric(data, pos + 8)
                fname, pos = _cstr(data, p)
                kind_ti = self._types.get(ti, (None, b""))
                entry = {"offset": offset, "type": self.describe(ti),
                         "size": self.size_of(ti)}
                if kind_ti[0] == LF_BITFIELD:
                    _b, length, position = struct.unpack_from(
                        "<IBB", kind_ti[1])
                    entry["bits"] = [position, length]
                fields[fname] = entry
            elif kind == LF_ENUMERATE:
                _attr = struct.unpack_from("<H", data, pos + 2)[0]
                _value, p = _numeric(data, pos + 4)
                _n, pos = _cstr(data, p)
            elif kind == LF_INDEX:
                _pad, ti = struct.unpack_from("<HI", data, pos + 2)
                more.append(ti)
                pos += 8
            elif kind == LF_NESTTYPE:
                _pad, _ti = struct.unpack_from("<HI", data, pos + 2)
                _n, pos = _cstr(data, pos + 8)
            elif kind == LF_STMEMBER:
                _attr, _ti = struct.unpack_from("<HI", data, pos + 2)
                _n, pos = _cstr(data, pos + 8)
            elif kind == LF_BCLASS:
                _attr, _ti = struct.unpack_from("<HI", data, pos + 2)
                _off, pos = _numeric(data, pos + 8)
            elif kind in (LF_VBCLASS, LF_IVBCLASS):
                _attr, _a, _b = struct.unpack_from("<HII", data, pos + 2)
                _x, p = _numeric(data, pos + 12)
                _y, pos = _numeric(data, p)
            elif kind == LF_VFUNCTAB:
                pos += 8
            elif kind == LF_ONEMETHOD:
                attr, _ti = struct.unpack_from("<HI", data, pos + 2)
                p = pos + 8
                if (attr >> 2) & 7 in (4, 6):   # introducing virtual
                    p += 4
                _n, pos = _cstr(data, p)
            elif kind == LF_METHOD:
                _count, _ml = struct.unpack_from("<HI", data, pos + 2)
                _n, pos = _cstr(data, pos + 8)
            else:
                raise PdbError("%s's field list holds member kind 0x%X, "
                               "which this reader does not know."
                               % (owner, kind))
        return more

    # --- public symbols ---------------------------------------------------------

    @_checked
    def symbols(self):
        """{name: RVA} of every public symbol, by its name as stored (x86
        names keep their decoration, such as _PsActiveProcessHead)."""
        if self._symbols is not None:
            return self._symbols
        dbi = self.msf.stream(3)
        if len(dbi) < 64:
            raise PdbError("The PDB has no debug information stream.")
        (_sig, _ver, _age, _gsi, _bld, _psi, _pdbver, sym_stream, _pdbbld,
         modi, secc, secmap, srcinfo, tsmap, _mfc, opt, ecinfo) = \
            struct.unpack_from("<iIIHHHHHHiiiiiIii", dbi)
        dbg_at = 64 + modi + secc + secmap + srcinfo + tsmap + ecinfo
        if dbg_at + opt > len(dbi) or opt < 12:
            raise PdbError("The PDB's debug header is missing.")
        # The optional debug header lists streams by role: 4 is the map
        # from the original layout to the image's, 5 the image's section
        # headers, 10 the original section headers. A kernel whose code
        # was rearranged after linking (Windows XP and Vista builds) keeps
        # its symbols in the original layout; they are carried into the
        # image through the map.
        dbg = dbi[dbg_at:dbg_at + opt]
        roles = struct.unpack_from("<%dH" % (len(dbg) // 2), dbg)

        def role(i):
            return roles[i] if i < len(roles) and roles[i] != 0xFFFF \
                else None

        omap = []
        if role(10) is not None:
            sections = self.msf.stream(role(10))
            if role(4) is not None:
                raw = self.msf.stream(role(4))
                pairs = struct.unpack_from("<%dI" % (len(raw) // 4 & ~1),
                                           raw)
                omap = sorted(zip(pairs[0::2], pairs[1::2]))
        elif role(5) is not None:
            sections = self.msf.stream(role(5))
        else:
            raise PdbError("The PDB names no section headers, so its "
                           "symbols' addresses cannot be worked out.")
        rvas = [struct.unpack_from("<I", sections, i + 12)[0]
                for i in range(0, len(sections) - 39, 40)]
        starts = [a for a, _ in omap]
        records = self.msf.stream(sym_stream)
        out = {}
        pos = 0
        while pos + 4 <= len(records):
            length, kind = struct.unpack_from("<HH", records, pos)
            if length < 2:
                break
            if kind == S_PUB32 and pos + 14 <= len(records):
                _flags, offset, seg = struct.unpack_from("<IIH", records,
                                                         pos + 4)
                name, _ = _cstr(records[:pos + 2 + length], pos + 14)
                if 1 <= seg <= len(rvas):
                    rva = rvas[seg - 1] + offset
                    if omap:
                        i = bisect.bisect_right(starts, rva) - 1
                        if i < 0 or not omap[i][1]:
                            rva = None      # dropped from the image
                        else:
                            rva = omap[i][1] + rva - omap[i][0]
                    if rva is not None:
                        out[name] = rva
            pos += 2 + length
        self._symbols = out
        return out


def read(path_or_bytes):
    if isinstance(path_or_bytes, (bytes, bytearray)):
        return Pdb(bytes(path_or_bytes))
    with open(path_or_bytes, "rb") as fh:
        return Pdb(fh.read())
