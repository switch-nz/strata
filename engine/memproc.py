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


def walk_list(r, head, limit, what="entries"):
    """The entries of a kernel doubly linked list (a _LIST_ENTRY head), in
    list order: ([(entry address, "forward" or "backward")], findings).
    Each link is checked both ways; where the forward walk breaks, the
    rest is walked backward from the head."""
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
            out.append((cur, direction))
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

    broke = walk(head, flink_at, blink_at, "forward")
    if broke is not None:
        forward = len(out)
        walk(head, blink_at, flink_at, "backward")
        if len(out) > forward:
            findings.append(
                "%d more %s were reached walking backward from the "
                "head." % (len(out) - forward, what))
    return out, findings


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
    if r.pointer(head) is None:
        raise ProcessListError(
            "The list head (PsActiveProcessHead, 0x%X) is not in the "
            "captured memory." % head)
    entries, findings = walk_list(r, head, limit, "processes")
    out = []
    for at, direction in entries:
        p = _process(r, at - links)
        p["reached"] = direction
        out.append(p)
    return {"processes": out, "findings": findings,
            "list_head": "0x%X" % head, "layout": layout["key"]}


# --- the pool scan ------------------------------------------------------------

# The pool tag the kernel allocates process objects under. Windows XP and
# Server 2003 set the top bit of the last byte on object allocations
# ("protected"), so both spellings are looked for.
PROCESS_TAGS = (b"Proc", b"Pro\xe3")

# FILETIME bounds a process's creation time can plausibly have: 1990 and
# 2100. Not a heuristic offset, a sanity bound on a value read through the
# layout.
FILETIME_MIN = 0x01A8E79FE1D58000
FILETIME_MAX = 0x0256D72C5D4F8000

SCAN_CHUNK = 16 << 20


class _PhysReader(_Reader):
    """The same typed reads, over physical memory."""

    def __init__(self, phys, layout, canonical):
        self.phys = phys
        self.layout = layout
        self.ptr = layout["pointer_size"]
        self.pfmt = "<Q" if self.ptr == 8 else "<I"
        self._canonical = canonical

    def raw(self, pa, n):
        if self.phys.present(pa, n) != [(pa, n)]:
            return None
        return self.phys.read_at(pa, n)

    def pointer(self, pa):
        data = self.raw(pa, self.ptr)
        if data is None:
            return None
        return self._canonical(struct.unpack(self.pfmt, data)[0])


def _plausible(r, pa, kernel_lo):
    """The process object at physical `pa`, if every value read through the
    layout is one a live or exited process can have; else None."""
    ep = r.layout["types"]["_EPROCESS"]
    if r.raw(pa, ep["size"]) is None:
        return None
    # The whole array: a 15-character name fills it (XP to 8.1 keep a
    # 16th byte for the NUL, Windows 10 has none).
    field = r.layout["types"]["_EPROCESS"]["fields"]["ImageFileName"]
    name = r.raw(pa + field["offset"], field["size"])
    text = name.split(b"\0", 1)[0]
    if not text or any(c < 0x20 or c > 0x7E for c in text):
        return None
    pid = r.value(pa, "_EPROCESS", "UniqueProcessId")
    ppid = r.value(pa, "_EPROCESS", "InheritedFromUniqueProcessId")
    if not pid or pid % 4 or pid >= 1 << 24 or \
            ppid is None or ppid % 4 or ppid >= 1 << 24:
        return None
    created = r.value(pa, "_EPROCESS", "CreateTime") or 0
    exited = r.value(pa, "_EPROCESS", "ExitTime") or 0
    # Only the System process (PID 4) has no creation time on some
    # releases; the idle process (PID 0) is never a pool allocation.
    if not created and pid != 4:
        return None
    if created and not FILETIME_MIN <= created <= FILETIME_MAX:
        return None
    if exited and (exited < created or exited > FILETIME_MAX):
        return None
    links = pa + r.offset("_EPROCESS", "ActiveProcessLinks")
    for at in (links, links + r.ptr):
        v = r.pointer(at)
        if v is None or (v and v < kernel_lo):
            return None
    pcb = r.offset("_EPROCESS", "Pcb")
    dtb = r.value(pa + pcb, "_KPROCESS", "DirectoryTableBase")
    if not dtb or dtb & ~0xFFF > r.phys.size:
        return None
    return _process(r, pa)


def pool_scan(phys, ident, layout, progress=None):
    """Process objects found by their pool allocations in physical memory,
    each checked value by value through the exact build's layout:
    [{"physical", ...the process fields}]. This finds processes that are
    no longer on the active list (exited, or unlinked to hide them)."""
    kernel = ident.get("kernel")
    if not kernel or not layout or layout.get("key") != kernel["symbol_key"]:
        raise ProcessListError(
            "The kernel's exact build and its structure layout are needed "
            "to scan for processes.")
    pool = layout["types"].get("_POOL_HEADER")
    if not pool or "PoolTag" not in pool["fields"]:
        raise ProcessListError("This build's layout has no pool header.")
    paging = memvirt.Paging(phys, int(ident["dtb"], 16), ident["mode"])
    r = _PhysReader(phys, layout, paging.canonical)
    kernel_lo = memvirt.kernel_range(ident["mode"])[0]
    unit = pool["size"]                     # pool blocks are header-sized
    tag_at = pool["fields"]["PoolTag"]["offset"]
    ep_size = layout["types"]["_EPROCESS"]["size"]
    window = 0x200                          # object headers before the body
    found = {}
    runs = phys.runs_present()
    total = sum(n for _, n in runs) or 1
    done = 0
    for start, length in runs:
        pos = start
        while pos < start + length:
            n = min(SCAN_CHUNK, start + length - pos)
            data = phys.read_at(pos, n + 4)
            for tag in PROCESS_TAGS:
                i = data.find(tag)
                while 0 <= i < n:
                    head = pos + i - tag_at
                    if head % unit == 0:
                        blocks = r.value(head, "_POOL_HEADER", "BlockSize")
                        if blocks and blocks * unit >= ep_size:
                            body = head + unit
                            stop = min(head + blocks * unit - ep_size,
                                       body + window)
                            while body <= stop:
                                p = _plausible(r, body, kernel_lo)
                                if p:
                                    p["physical"] = "0x%X" % body
                                    # Pool type 0: the block was freed;
                                    # what follows its header may already
                                    # be reused, the object is a remnant.
                                    p["freed"] = r.value(
                                        head, "_POOL_HEADER",
                                        "PoolType") == 0
                                    found[body] = p
                                    break
                                body += unit
                    i = data.find(tag, i + 1)
            pos += n
            done += n
            if progress:
                progress(done / total)
    return [found[k] for k in sorted(found)]


def _link_parents(procs):
    """Each process's parent, where one can be named: the process whose
    PID is this one's parent PID and which was created before it. A PID is
    reused once its process exits, so a process with that PID created
    later is not the parent (the parent has gone), and is said so.
    Copies of listed processes are left out. Sets "parent" (an index into
    `procs`, or None) and "parent_note"."""
    by_pid = {}
    for i, p in enumerate(procs):
        if not p.get("copy_of_listed") and p.get("pid") is not None:
            by_pid.setdefault(p["pid"], []).append(i)
    for i, p in enumerate(procs):
        p["parent"] = None
        p["parent_note"] = None
        if p.get("copy_of_listed") or not p.get("ppid") or \
                p.get("ppid") == p.get("pid"):
            continue
        cands = [j for j in by_pid.get(p["ppid"], []) if j != i]
        if not cands:
            p["parent_note"] = "absent"
            continue
        # The System process (PID 4) never exits, so its PID is never
        # reused; its recorded creation time can be missing (XP) or later
        # than the processes it starts (the Windows 10 Registry process).
        older = [j for j in cands if procs[j].get("pid") == 4 or
                 not procs[j].get("created") or not p.get("created") or
                 procs[j]["created"] <= p["created"]]
        if not older:
            # Only a later process holds that PID now: it was reused.
            p["parent_note"] = "pid_reused"
            continue
        # The latest one created before the child is its parent.
        p["parent"] = max(older, key=lambda j: procs[j].get("created") or "")


def processes(phys, ident, layout, progress=None):
    """The active list and the pool scan side by side: every process from
    either, with where it was found. A process the scan finds that is not
    on the list is a finding to look at (it exited, or was unlinked); one
    on the list the scan misses is reported too."""
    listed = active_processes(phys, ident, layout)
    scanned = pool_scan(phys, ident, layout, progress)
    paging = memvirt.Paging(phys, int(ident["dtb"], 16), ident["mode"])
    by_pa = {int(p["physical"], 16): p for p in scanned}
    out = []
    for p in listed["processes"]:
        try:
            pa = paging.translate(int(p["eprocess"], 16))[0]
        except memvirt.Unavailable:
            pa = None
        if isinstance(pa, tuple):       # in the page file, not physical
            pa = None
        p = dict(p, physical="0x%X" % pa if pa is not None else None,
                 on_list=True, in_scan=pa in by_pa, copy_of_listed=False)
        by_pa.pop(pa, None)
        out.append(p)
    # A process object off the list with the same PID and creation time as
    # one on it is another copy of that process's object (memory keeps
    # stale copies of pages), not another process.
    same = {(p["pid"], p["created"]) for p in out}
    for pa, p in sorted(by_pa.items()):
        out.append(dict(p, eprocess=None, on_list=False, in_scan=True,
                        copy_of_listed=(p["pid"], p["created"]) in same))
    _link_parents(out)
    findings = list(listed["findings"])
    gone = [p for p in out if not p["on_list"] and not p["copy_of_listed"]]
    copies = sum(1 for p in out if p.get("copy_of_listed"))
    if gone:
        live = [p for p in gone if not p["exited"]]
        findings.append(
            "%d process objects were found in memory that are not on the "
            "active list: %d record an exit time, %d do not. A process "
            "with no exit time that is off the list may have been "
            "unlinked to hide it, or its object may be a leftover of a "
            "process whose exit was never recorded." % (
                len(gone), len(gone) - len(live), len(live)))
    if copies:
        findings.append(
            "%d more objects are copies of processes on the list (same PID "
            "and creation time at another physical address)." % copies)
    return {"processes": out, "findings": findings,
            "list_head": listed["list_head"], "layout": listed["layout"],
            "listed": len(listed["processes"]), "scanned": len(scanned)}
