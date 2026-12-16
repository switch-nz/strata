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
from .memmod import _check, _string

MAX_HANDLES = 1 << 20
MAX_KEY_DEPTH = 512
PAGE = 0x1000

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
        self.cookie = None
        if "ObHeaderCookie" in layout["symbols"]:
            self.cookie = r.unsigned(
                r.paging.canonical(self.base +
                                   layout["symbols"]["ObHeaderCookie"]), 1)

    def size(self, struct_name):
        t = self.layout["types"].get(struct_name)
        return t["size"] if t else None

    def type_name(self, header):
        """The object's type name, or None if it cannot be read."""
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
        if not obj:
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
            parts.append(data.decode("latin-1") if compressed
                         else data.decode("utf-16-le", "replace"))
            kcb = r.value(kcb, "_CM_KEY_CONTROL_BLOCK", "ParentKcb")
            if kcb is None:
                return None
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
        return {"type": kind, "object": "0x%X" % body, "name": name}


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


def _bottom_pages(r, code, levels):
    """(first handle index, page address or None) for each bottom page of
    the table, in handle order."""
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
        if levels == 1:
            yield i * span, p
        else:
            for first, page in _bottom_pages(r, p, levels - 1):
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
    limit = r.value(table, "_HANDLE_TABLE", "NextHandleNeedingPool")
    esize = layout["types"]["_HANDLE_TABLE_ENTRY"]["size"]
    entries = PAGE // esize
    objects = _Objects(r, kernel, layout)
    out = []
    findings = []
    missing = 0
    for first, page in _bottom_pages(r, code, levels):
        if limit is not None and first * 4 >= limit:
            break
        if page is None:
            missing += 1
            continue
        page = paging.canonical(page)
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
            h = {"handle": value, "access": access,
                 "header": "0x%X" % header}
            if r.raw(header, 8) is None:
                h.update(type=None, object=None, name=None,
                         note="The object is not in the captured memory.")
            else:
                h.update(objects.describe(header))
            out.append(h)
            if len(out) >= MAX_HANDLES:
                findings.append("Stopped after %d handles." % MAX_HANDLES)
                return {"handles": out, "findings": findings}
    if missing:
        findings.append(
            "%d page(s) of this process's handle table are not in the "
            "captured memory; the handles on them are not listed."
            % missing)
    return {"handles": out, "findings": findings,
            "table": "0x%X" % table}
