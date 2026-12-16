"""Windows processes in a memory image, read through the kernel's own
structures.

Only with the exact build's layout (engine/kernelsyms.py): every offset
comes from that build's symbols, never from a neighbouring build or a
pattern. The active process list is the kernel's doubly linked list headed
at PsActiveProcessHead. Each link is checked both ways (the next entry's
back link must point at the one before), so a list that has been cut, or
an entry unlinked to hide a process, is reported where it breaks; the walk
then continues backwards from the head so the entries past the break are
still listed, marked as reached that way.
"""

import datetime
import struct

from . import memvirt

MAX_PROCESSES = 1 << 16


class ProcessListError(Exception):

    def __init__(self, message):
        super().__init__(message)
        self.message = message


def filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1) +
                datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None


class _Reader:
    """Typed reads of kernel virtual memory with the layout's field
    offsets."""

    def __init__(self, paging, layout):
        self.paging = paging
        self.layout = layout
        self.ptr = layout["pointer_size"]
        self.pfmt = "<Q" if self.ptr == 8 else "<I"

    def field(self, struct_name, name):
        t = self.layout["types"].get(struct_name)
        if not t:
            return None
        return t["fields"].get(name)

    def offset(self, struct_name, name):
        f = self.field(struct_name, name)
        if f is None:
            raise ProcessListError(
                "This build's layout has no %s.%s." % (struct_name, name))
        return f["offset"]

    def raw(self, va, n):
        return self.paging.read_present(va, n)

    def pointer(self, va):
        data = self.raw(va, self.ptr)
        if data is None:
            return None
        return self.paging.canonical(struct.unpack(self.pfmt, data)[0])

    def unsigned(self, va, size):
        data = self.raw(va, size)
        if data is None:
            return None
        return int.from_bytes(data, "little")

    def value(self, base, struct_name, name):
        """A field read as an unsigned number of its own size (a pointer
        is a number here too), with a bitfield's bits taken out; None if
        the field is not in this build or its bytes are not in memory."""
        f = self.field(struct_name, name)
        if f is None:
            return None
        size = f["size"]
        if f["type"].startswith("array["):
            # The first element (32-bit Windows keeps DirectoryTableBase
            # as two longs; the first is the page directory).
            count = int(f["type"][6:f["type"].index("]")]) or 1
            size //= count
        if size not in (1, 2, 4, 8):
            size = self.ptr
        v = self.unsigned(base + f["offset"], size)
        if v is not None and "bits" in f:
            pos, length = f["bits"]
            v = (v >> pos) & ((1 << length) - 1)
        return v


def _process(r, eprocess):
    links = r.offset("_EPROCESS", "ActiveProcessLinks")
    name = r.raw(eprocess + r.offset("_EPROCESS", "ImageFileName"), 15)
    pcb = r.offset("_EPROCESS", "Pcb")
    dtb = r.value(eprocess + pcb, "_KPROCESS", "DirectoryTableBase")
    pid = r.value(eprocess, "_EPROCESS", "UniqueProcessId")
    ppid = r.value(eprocess, "_EPROCESS", "InheritedFromUniqueProcessId")
    created = r.value(eprocess, "_EPROCESS", "CreateTime")
    exited = r.value(eprocess, "_EPROCESS", "ExitTime")
    peb = r.value(eprocess, "_EPROCESS", "Peb")
    threads = r.value(eprocess, "_EPROCESS", "ActiveThreads")
    wow64 = r.value(eprocess, "_EPROCESS", "WoW64Process")
    if wow64 is None:
        wow64 = r.value(eprocess, "_EPROCESS", "Wow64Process")
    return {
        "eprocess": "0x%X" % eprocess,
        "links": "0x%X" % (eprocess + links),
        "pid": pid,
        "ppid": ppid,
        "name": None if name is None else
        name.split(b"\0", 1)[0].decode("latin-1"),
        "created": filetime(created),
        "exited": filetime(exited),
        "threads": threads,
        "dtb": None if dtb is None else "0x%X" % dtb,
        "peb": "0x%X" % peb if peb else None,
        "wow64": bool(wow64) if wow64 is not None else None,
    }


def active_processes(phys, ident, layout, limit=MAX_PROCESSES):
    """The processes on the kernel's active list, in list order:
    {"processes": [...], "findings": [...]}. Each process records how it
    was reached ("forward" from the list head, or "backward" when the
    forward walk broke before it)."""
    kernel = ident.get("kernel")
    if not kernel or not layout:
        raise ProcessListError(
            "The kernel's exact build and its structure layout are needed "
            "to read its processes.")
    if layout.get("key") != kernel["symbol_key"]:
        raise ProcessListError(
            "The structure layout is for %s, not this kernel (%s)."
            % (layout.get("key"), kernel["symbol_key"]))
    if "PsActiveProcessHead" not in layout["symbols"]:
        raise ProcessListError(
            "This build's symbols give no PsActiveProcessHead.")
    paging = memvirt.Paging(phys, int(ident["dtb"], 16), ident["mode"])
    r = _Reader(paging, layout)
    head = paging.canonical(kernel["base"] +
                            layout["symbols"]["PsActiveProcessHead"])
    links = r.offset("_EPROCESS", "ActiveProcessLinks")
    blink_at = r.offset("_LIST_ENTRY", "Blink")
    flink_at = r.offset("_LIST_ENTRY", "Flink")
    findings = []
    out = []
    seen = {head}

    def walk(start, step, back, direction):
        prev = start
        cur = r.pointer(start + step)
        while cur is not None and cur not in seen:
            if len(out) >= limit:
                findings.append("The list is longer than %d entries; the "
                                "rest is not listed." % limit)
                return None
            back_link = r.pointer(cur + back)
            if back_link is None:
                findings.append(
                    "Walking %s from the list head, the entry at 0x%X is "
                    "not in the captured memory." % (direction, cur))
                return cur
            if back_link != prev:
                findings.append(
                    "Walking %s from the list head, the entry at 0x%X does "
                    "not link back to the one before it (0x%X): the list "
                    "is broken or was altered here." % (direction, cur,
                                                        prev))
                return cur
            seen.add(cur)
            p = _process(r, cur - links)
            p["reached"] = direction
            out.append(p)
            prev = cur
            cur = r.pointer(cur + step)
        if cur is None:
            findings.append(
                "Walking %s, the link after 0x%X is not in the captured "
                "memory." % (direction, prev))
            return prev
        if cur != start and direction == "forward":
            findings.append(
                "Walking %s, the list loops back to 0x%X without reaching "
                "its head again." % (direction, cur))
            return cur
        return None

    if r.pointer(head) is None:
        raise ProcessListError(
            "The list head (PsActiveProcessHead, 0x%X) is not in the "
            "captured memory." % head)
    broke = walk(head, flink_at, blink_at, "forward")
    if broke is not None:
        forward = len(out)
        walk(head, blink_at, flink_at, "backward")
        if len(out) > forward:
            findings.append(
                "%d more processes were reached walking backward from the "
                "head." % (len(out) - forward))
    return {"processes": out, "findings": findings,
            "list_head": "0x%X" % head, "layout": layout["key"]}
