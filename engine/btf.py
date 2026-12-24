"""BTF: the type information a Linux kernel carries about itself.

Distribution kernels since about 2020 are built with CONFIG_DEBUG_INFO_BTF,
which puts the layout of every kernel structure into the kernel's own
read-only data (the .BTF section, also /sys/kernel/btf/vmlinux), so it is in
a memory image of the machine and describes exactly the kernel that was
running. The format is documented in the kernel tree
(Documentation/bpf/btf.rst): a header, a table of type records numbered from
1 in order, and a table of NUL-terminated names.

Only what is needed to read structures is kept: where each named member is,
how big it is, and what it points at.
"""

import struct

MAGIC = 0xEB9F

INT, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF, VOLATILE, CONST, \
    RESTRICT, FUNC, FUNC_PROTO, VAR, DATASEC, FLOAT, DECL_TAG, TYPE_TAG, \
    ENUM64 = range(1, 20)

MODIFIERS = (TYPEDEF, VOLATILE, CONST, RESTRICT, TYPE_TAG)

# What follows a record's 12 bytes: (fixed bytes, bytes for each of `vlen`).
EXTRA = {INT: (4, 0), PTR: (0, 0), ARRAY: (12, 0), STRUCT: (0, 12),
         UNION: (0, 12), ENUM: (0, 8), FWD: (0, 0), TYPEDEF: (0, 0),
         VOLATILE: (0, 0), CONST: (0, 0), RESTRICT: (0, 0), FUNC: (0, 0),
         FUNC_PROTO: (0, 8), VAR: (4, 0), DATASEC: (0, 12), FLOAT: (0, 0),
         DECL_TAG: (4, 0), TYPE_TAG: (0, 0), ENUM64: (0, 12)}

MAX_NESTING = 32
MAX_STRUCT = 1 << 20                    # no kernel structure is near this


class BtfError(Exception):

    def __init__(self, message):
        super().__init__(message)
        self.message = message


class Btf:

    def __init__(self, data, pointer_size=8):
        if len(data) < 24:
            raise BtfError("The type information is cut short.")
        magic, version, _flags, hdr, type_off, type_len, str_off, str_len = \
            struct.unpack_from("<HBBIIIII", data)
        if magic != MAGIC or version != 1:
            raise BtfError("This is not BTF type information (version 1).")
        types, strings = hdr + type_off, hdr + str_off
        if hdr < 24 or types + type_len > len(data) or \
                strings + str_len > len(data):
            raise BtfError("The type information's header does not fit it.")
        self.data = data
        self.pointer_size = pointer_size
        self._strings = data[strings:strings + str_len]
        self._at = [0]                  # type 0 is void
        self._named = {}                # struct/union name offset -> ids
        self._cache = {}
        pos, end = types, types + type_len
        unpack = struct.Struct("<III").unpack_from
        while pos < end:
            if pos + 12 > end:
                raise BtfError("A type record is cut short.")
            name, info, _size = unpack(data, pos)
            kind = info >> 24 & 0x1F
            extra = EXTRA.get(kind)
            if extra is None:
                raise BtfError("Type record %d is of kind %d, which is not "
                               "known." % (len(self._at), kind))
            if kind in (STRUCT, UNION) and name:
                self._named.setdefault(name, []).append(len(self._at))
            self._at.append(pos)
            pos += 12 + extra[0] + extra[1] * (info & 0xFFFF)
        if pos != end:
            raise BtfError("The type records run past their table.")

    def __len__(self):
        return len(self._at) - 1

    def _name(self, off):
        end = self._strings.find(b"\0", off)
        if off >= len(self._strings) or end < 0:
            raise BtfError("A name is outside the name table.")
        return self._strings[off:end].decode("utf-8", "replace")

    def _record(self, tid):
        """(name offset, kind, vlen, kind flag, size or type, position of
        what follows) of type `tid`."""
        if not 0 < tid < len(self._at):
            raise BtfError("Type %d does not exist." % tid)
        pos = self._at[tid]
        name, info, size = struct.unpack_from("<III", self.data, pos)
        return name, info >> 24 & 0x1F, info & 0xFFFF, info >> 31, size, \
            pos + 12

    def strip(self, tid):
        """`tid` without typedefs, const and the like."""
        for _ in range(MAX_NESTING):
            if tid == 0:
                return 0
            r = self._record(tid)
            if r[1] not in MODIFIERS:
                return tid
            tid = r[4]
        raise BtfError("Type %d is nested too deeply." % tid)

    def size(self, tid, depth=0):
        tid = self.strip(tid)
        if tid == 0:
            return 0
        _n, kind, _v, _f, size, body = self._record(tid)
        if kind == PTR:
            return self.pointer_size
        if kind == ARRAY:
            if depth > MAX_NESTING:
                raise BtfError("Type %d is nested too deeply." % tid)
            elem, _index, count = struct.unpack_from("<III", self.data, body)
            return count * self.size(elem, depth + 1)
        if kind in (INT, STRUCT, UNION, ENUM, ENUM64, FLOAT):
            return size
        return 0

    def _members(self, tid, base, out, depth=0):
        """Members of a struct, those of its unnamed members included:
        name -> (bit offset, bit size or 0, type)."""
        if depth > MAX_NESTING:
            raise BtfError("Type %d is nested too deeply." % tid)
        _n, kind, vlen, flag, _size, body = self._record(tid)
        for i in range(vlen):
            name, mtype, off = struct.unpack_from("<III", self.data,
                                                  body + 12 * i)
            bits = off >> 24 if flag else 0
            at = base + (off & 0xFFFFFF if flag else off)
            text = self._name(name)
            if text:
                out.setdefault(text, (at, bits, mtype))
                continue
            inner = self.strip(mtype)
            if inner and self._record(inner)[1] in (STRUCT, UNION):
                self._members(inner, at, out, depth + 1)

    def _members_of(self, tid):
        got = self._cache.get(tid)
        if got is None:
            got = {}
            self._members(tid, 0, got)
            self._cache[tid] = got
        return got

    def struct_id(self, name):
        """The type number of `struct name`, or None if there is none. Two
        different structures can share a name (each private to one source
        file): then the name alone does not say which is meant, and that is
        an error."""
        raw = name.encode()
        for off, ids in self._named.items():
            end = off + len(raw)
            if self._strings[off:end] == raw and \
                    self._strings[end:end + 1] == b"\0":
                if len(ids) > 1:
                    raise BtfError("This kernel has %d different structures "
                                   "named %s." % (len(ids), name))
                return ids[0]
        return None

    def has(self, name, path=None):
        try:
            if path is None:
                return self.struct_id(name) is not None
            self.field(name, path)
            return True
        except BtfError:
            return False

    def field(self, name, path):
        """(byte offset, size in bytes, type) of a member of `struct name`;
        `path` may go into nested structures ("f_path.dentry")."""
        key = (name, path)
        got = self._cache.get(key)
        if got is not None:
            return got
        tid = self.struct_id(name)
        if tid is None:
            raise BtfError("This kernel has no struct %s." % name)
        at = 0
        for part in path.split("."):
            tid = self.strip(tid)
            if not tid or self._record(tid)[1] not in (STRUCT, UNION) or \
                    part not in self._members_of(tid):
                raise BtfError("This kernel's struct %s has no %s."
                               % (name, path))
            off, bits, tid = self._members_of(tid)[part]
            if bits or off % 8:
                raise BtfError("%s.%s is a bit field." % (name, path))
            at += off // 8
        size = self.size(tid)
        if at + size > self.struct_size(name):
            raise BtfError("%s.%s is outside its structure." % (name, path))
        got = self._cache[key] = (at, size, tid)
        return got

    def offset(self, name, path, size=None):
        """Where a member is; with `size`, it must be that big."""
        at, got, _t = self.field(name, path)
        if size is not None and got != size:
            raise BtfError("%s.%s is %d bytes, not %d." % (
                name, path, got, size))
        return at

    def struct_size(self, name):
        tid = self.struct_id(name)
        if tid is None:
            raise BtfError("This kernel has no struct %s." % name)
        size = self.size(tid)
        if size > MAX_STRUCT:
            raise BtfError("Struct %s is said to be %d bytes." % (name, size))
        return size
