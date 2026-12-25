"""The handles a Windows process holds, read from a memory image through
the kernel's own structures with the exact build's layout
(engine/kernelsyms.py).

A process's handle table (_EPROCESS.ObjectTable) is a tree of pages: one,
two or three levels, given by the low two bits of its TableCode. The bottom
pages hold the entries; handle values count up in fours through them. Each
used entry points at an object header, which names the object's type
(directly on older Windows, by an index into ObTypeIndexTable on newer, and
on Windows 10 that index is scrambled with ObHeaderCookie and the header's
own address, which is undone here). An object's name comes from its own
optional name header, or for files, registry keys, processes and threads
from the object itself.

The first entry of each bottom page never holds a handle (Windows keeps
table information there), so it is not read as one. Handle values at or
past the table's NextHandleNeedingPool were never handed out and are not
read either. Nothing here guesses: an entry whose object header is not in
the captured memory is listed with what the entry itself says, and the
reason.
"""

from . import memproc, memvirt
from .memmod import _check, _string, not_a_name

MAX_HANDLES = 1 << 20
MAX_KEY_DEPTH = 512
PAGE = 0x1000
KEY_HIVE_EXIT = 0x02
KEY_HIVE_ENTRY = 0x04

# Bits of _OBJECT_HEADER.InfoMask, in the order the optional headers sit
# below the object header (the lowest bit's header is nearest).
INFO_HEADERS = (
    (0x01, "_OBJECT_HEADER_CREATOR_INFO"),
    (0x02, "_OBJECT_HEADER_NAME_INFO"),
    (0x04, "_OBJECT_HEADER_HANDLE_INFO"),
    (0x08, "_OBJECT_HEADER_QUOTA_INFO"),
    (0x10, "_OBJECT_HEADER_PROCESS_INFO"),
    (0x20, "_OBJECT_HEADER_AUDIT_INFO"),
    (0x40, "_OBJECT_HEADER_EXTENDED_INFO"),
    (0x80, "_OBJECT_HEADER_PADDING_INFO"),
)


class _Objects:
    """Object headers, types and names, read in kernel memory."""

    def __init__(self, r, kernel, layout):
        self.r = r
        self.layout = layout
        self.base = kernel["base"]
        self.body = r.offset("_OBJECT_HEADER", "Body")
        self.types = {}
        self.valid_types = {}
        self.type_type = None
        if "ObpTypeObjectType" in layout["symbols"]:
            # The kernel's "Type" type: every type object is one of these.
            self.type_type = r.pointer(r.paging.canonical(
                self.base + layout["symbols"]["ObpTypeObjectType"]))
        self.cookie = None
        if "ObHeaderCookie" in layout["symbols"]:
            self.cookie = r.unsigned(
                r.paging.canonical(self.base +
                                   layout["symbols"]["ObHeaderCookie"]), 1)

    def size(self, struct_name):
        t = self.layout["types"].get(struct_name)
        return t["size"] if t else None

    def type_object(self, header):
        """The address of the object's type object, or None."""
        r = self.r
        if r.field("_OBJECT_HEADER", "TypeIndex"):
            index = r.value(header, "_OBJECT_HEADER", "TypeIndex")
            if index is None:
                return None
            if "ObHeaderCookie" in self.layout["symbols"]:
                if self.cookie is None:
                    return None
                index ^= self.cookie ^ ((header >> 8) & 0xFF)
            table = self.layout["symbols"].get("ObTypeIndexTable")
            if table is None:
                return None
            obj = r.pointer(r.paging.canonical(self.base + table) +
                            index * r.ptr)
        else:
            obj = r.value(header, "_OBJECT_HEADER", "Type")
            if obj is not None:
                obj = r.paging.canonical(obj)
        return obj or None

    def is_type(self, obj):
        """Whether `obj` is one of the kernel's type objects: its own
        header's type is the kernel's "Type" type. A handle entry left
        over in a table that is being torn down, or a pointer into memory
        since reused, fails this."""
        if not self.type_type:
            return False
        if obj not in self.valid_types:
            self.valid_types[obj] = obj == self.type_type or \
                self.type_object(self.header_of(obj)) == self.type_type
        return self.valid_types[obj]

    def type_name(self, header):
        """The object's type name; None if its type cannot be read or is
        not one of the kernel's types."""
        r = self.r
        obj = self.type_object(header)
        if not obj or not self.is_type(obj):
            return None
        if obj not in self.types:
            self.types[obj] = _string(
                r, obj + r.offset("_OBJECT_TYPE", "Name"))
        return self.types[obj]

    def name_info(self, header):
        """The object's own name (from its name header), "" if it has
        none, None if it cannot be read."""
        r = self.r
        if r.field("_OBJECT_HEADER", "InfoMask"):
            mask = r.value(header, "_OBJECT_HEADER", "InfoMask")
            if mask is None:
                return None
            if not mask & 0x02:
                return ""
            below = 0
            for bit, struct_name in INFO_HEADERS:
                if mask & bit:
                    size = self.size(struct_name)
                    if size is None:
                        return None
                    below += size
                if bit == 0x02:
                    break
        else:
            below = r.value(header, "_OBJECT_HEADER", "NameInfoOffset")
            if below is None:
                return None
            if not below:
                return ""
        return _string(r, header - below +
                       r.offset("_OBJECT_HEADER_NAME_INFO", "Name"))

    def header_of(self, body):
        return body - self.body

    def file_name(self, body):
        r = self.r
        name = _string(r, body + r.offset("_FILE_OBJECT", "FileName"))
        device = r.value(body, "_FILE_OBJECT", "DeviceObject")
        dev = None
        if device:
            dev = self.name_info(self.header_of(r.paging.canonical(device)))
        if dev:
            return "\\Device\\" + dev + (name or "")
        return name

    def key_name(self, body):
        """The full path of a registry key, from its control blocks up to
        the root: \\REGISTRY\\MACHINE\\..."""
        r = self.r
        kcb = r.value(body, "_CM_KEY_BODY", "KeyControlBlock")
        parts = []
        seen = set()
        name_at = r.offset("_CM_NAME_CONTROL_BLOCK", "Name")
        while kcb:
            kcb = r.paging.canonical(kcb)
            if kcb in seen or len(parts) > MAX_KEY_DEPTH:
                return None
            seen.add(kcb)
            block = r.value(kcb, "_CM_KEY_CONTROL_BLOCK", "NameBlock")
            if not block:
                return None
            block = r.paging.canonical(block)
            length = r.value(block, "_CM_NAME_CONTROL_BLOCK", "NameLength")
            compressed = r.value(block, "_CM_NAME_CONTROL_BLOCK",
                                 "Compressed")
            if length is None or compressed is None:
                return None
            data = r.raw(block + name_at, length) if length else b""
            if data is None:
                return None
            parent = r.value(kcb, "_CM_KEY_CONTROL_BLOCK", "ParentKcb")
            if parent is None:
                return None
            # Since Windows 10 1607 a hive's root key has a control block
            # of its own (KEY_HIVE_ENTRY) under the key it is mounted at
            # (KEY_HIVE_EXIT); the path names the mount point, not the
            # root key's own stored name.
            flags = r.value(kcb, "_CM_KEY_CONTROL_BLOCK", "Flags") or 0
            pflags = r.value(r.paging.canonical(parent),
                             "_CM_KEY_CONTROL_BLOCK", "Flags") \
                if parent else 0
            if not (flags & KEY_HIVE_ENTRY and (pflags or 0) &
                    KEY_HIVE_EXIT):
                parts.append(data.decode("latin-1") if compressed
                             else data.decode("utf-16-le", "replace"))
            kcb = parent
        return "\\" + "\\".join(reversed(parts))

    def describe(self, header):
        """{"type", "object", "name"} for one object header."""
        r = self.r
        kind = self.type_name(header)
        body = header + self.body
        name = None
        if kind == "File":
            name = self.file_name(body)
        elif kind == "Key":
            name = self.key_name(body)
        elif kind == "Process":
            pid = r.value(body, "_EPROCESS", "UniqueProcessId")
            image = r.raw(body + r.offset("_EPROCESS", "ImageFileName"), 15)
            if pid is not None and image is not None:
                name = "%s (PID %d)" % (
                    image.split(b"\0", 1)[0].decode("latin-1"), pid)
        elif kind == "Thread":
            cid = r.offset("_ETHREAD", "Cid")
            tid = r.value(body + cid, "_CLIENT_ID", "UniqueThread")
            pid = r.value(body + cid, "_CLIENT_ID", "UniqueProcess")
            if tid is not None and pid is not None:
                name = "TID %d in PID %d" % (tid, pid)
        if name is None and kind is not None:
            name = self.name_info(header) or None
        out = {"type": kind, "object": "0x%X" % body, "name": name}
        if kind != "Key" and not_a_name(name):
            out.update(name=None, note="The memory its name was in holds "
                                       "other data now.")
        return out


def _entry_header(r, entry):
    """(object header address or None for a free entry, granted access),
    from one handle table entry."""
    t = "_HANDLE_TABLE_ENTRY"
    bits = r.field(t, "ObjectPointerBits")
    if bits:
        # Windows 8 and later: the header's address without its low
        # (alignment) bits and, on 64-bit, its top (sign) bits.
        v = r.value(entry, t, "ObjectPointerBits")
        if not v:
            return None, None
        width = 48 if r.ptr == 8 else 32
        header = r.paging.canonical(v << (width - bits["bits"][1]))
        return header, r.value(entry, t, "GrantedAccessBits")
    v = r.value(entry, t, "Object")
    if not v:
        return None, None
    # Older Windows: the header's address with three attribute bits.
    return r.paging.canonical(v & ~7), r.value(entry, t, "GrantedAccess")


def _bottom_pages(r, code, levels, seen):
    """(first handle index, page address or None) for each bottom page of
    the table, in handle order. A page already in `seen` is given as 0:
    Windows never puts one page in a table twice, so reading it again would
    list handles that do not exist."""
    if code in seen:
        yield 0, 0
        return
    seen.add(code)
    per = PAGE // r.ptr
    entries = PAGE // r.layout["types"]["_HANDLE_TABLE_ENTRY"]["size"]
    if levels == 0:
        yield 0, code
        return
    span = entries * (per ** (levels - 1))
    for i in range(per):
        p = r.pointer(code + i * r.ptr)
        if not p:
            # A NULL pointer ends the used part of the table; an unread one
            # is a gap.
            if p is None:
                yield i * span, None
                continue
            return
        for first, page in _bottom_pages(r, p, levels - 1, seen):
            yield i * span + first, page


def process_handles(phys, ident, layout, process):
    """The handles one process (as memproc lists it) holds, in handle
    order: {"handles": [...], "findings": [...]} or {"handles": [],
    "unavailable": reason}."""
    kernel = _check(ident, layout)
    if not layout["types"].get("_HANDLE_TABLE_ENTRY"):
        return {"handles": [], "findings": [], "unavailable":
                "This build's layout has no handle table entry."}
    if not process.get("eprocess"):
        return {"handles": [], "findings": [], "unavailable":
                "The process object's address is not known."}
    paging = memvirt.Paging(phys, int(ident["dtb"], 16), ident["mode"])
    r = memproc._Reader(paging, layout)
    ep = int(process["eprocess"], 16)
    table = r.value(ep, "_EPROCESS", "ObjectTable")
    if table is None:
        return {"handles": [], "findings": [], "unavailable":
                "The process object (0x%X) is not in the captured memory."
                % ep}
    if not table:
        return {"handles": [], "findings": [], "unavailable":
                "The process has no handle table (it had exited)."}
    table = paging.canonical(table)
    code = r.value(table, "_HANDLE_TABLE", "TableCode")
    if code is None:
        return {"handles": [], "findings": [], "unavailable":
                "The process's handle table (0x%X) is not in the captured "
                "memory." % table}
    levels = code & 3
    if levels > 2:
        return {"handles": [], "findings": [], "unavailable":
                "The handle table (0x%X) says it has %d levels; Windows "
                "uses at most 3." % (table, levels + 1)}
    code = paging.canonical(code & ~3)
    count = r.value(table, "_HANDLE_TABLE", "HandleCount")
    if count == 0:
        # Older Windows keeps a count: a table holding none is one being
        # torn down (the process was exiting); what its pages hold now is
        # not handles.
        return {"handles": [], "findings": [], "table": "0x%X" % table,
                "unavailable": "The process's handle table (0x%X) records "
                               "no open handles (the process was "
                               "exiting)." % table}
    if code % PAGE:
        return {"handles": [], "findings": [], "table": "0x%X" % table,
                "unavailable": "The handle table's first page (0x%X) is not "
                               "on a page boundary, so the table is not in "
                               "a usable state; its entries are not read."
                               % code}
    limit = r.value(table, "_HANDLE_TABLE", "NextHandleNeedingPool")
    esize = layout["types"]["_HANDLE_TABLE_ENTRY"]["size"]
    entries = PAGE // esize
    objects = _Objects(r, kernel, layout)
    out = []
    findings = []
    missing = repeated = other = 0
    for first, page in _bottom_pages(r, code, levels, set()):
        if limit is not None and first * 4 >= limit:
            break
        if page is None:
            missing += 1
            continue
        if not page:
            repeated += 1
            continue
        page = paging.canonical(page)
        if page % PAGE:
            findings.append("A page of the handle table (0x%X, handles "
                            "from 0x%X) is not on a page boundary; it is "
                            "not read." % (page, first * 4))
            continue
        data = r.raw(page, PAGE)
        if data is None:
            missing += 1
            continue
        for i in range(1, entries):
            value = (first + i) * 4
            if limit is not None and value >= limit:
                break
            header, access = _entry_header(r, page + i * esize)
            if header is None:
                continue
            if not r.paging.in_kernel(header):
                other += 1          # every object is in kernel memory
                continue
            h = {"handle": value, "access": access,
                 "header": "0x%X" % header}
            if r.raw(header, 8) is None:
                h.update(type=None, object=None, name=None,
                         note="The object is not in the captured memory.")
            else:
                h.update(objects.describe(header))
                if h["type"] is None:
                    h["note"] = ("The entry does not point at an object "
                                 "of any of the kernel's types (a stale "
                                 "entry, or memory since reused).")
            out.append(h)
            if len(out) >= MAX_HANDLES:
                findings.append("Stopped after %d handles." % MAX_HANDLES)
                return {"handles": out, "findings": findings}
    if other:
        findings.append(
            "%d entries of this process's handle table do not point into "
            "the kernel's memory, as every handle does; they hold other "
            "data and are not listed." % other)
    if repeated:
        findings.append(
            "%d entries of this process's handle table name a page the "
            "table already uses, which Windows never does; each page is "
            "read once. The table was changing while the memory was "
            "captured, or is damaged or was altered." % repeated)
    if missing:
        findings.append(
            "%d page(s) of this process's handle table are not in the "
            "captured memory; the handles on them are not listed."
            % missing)
    return {"handles": out, "findings": findings,
            "table": "0x%X" % table}
