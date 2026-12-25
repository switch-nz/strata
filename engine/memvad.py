"""A Windows process's memory regions, read from a memory image through
the kernel's own structures with the exact build's layout
(engine/kernelsyms.py), and the regions that look like code put there
by hand (injected code).

Windows keeps one virtual address descriptor (VAD) per region a process
has reserved, in a balanced tree hung from _EPROCESS.VadRoot: on XP a
pointer to the root VAD, on Vista and 7 a table whose BalancedRoot's
right child is the root, on 8 and later an _RTL_AVL_TREE. Each VAD gives
the region's first and last page, its protection (an index into the
kernel's own MmProtectToValue table, read from memory here), whether it
is private memory, and for a mapped file the section's control area and
file object.

A region is listed as possible injected code when it holds something (a
captured page that is not all zeros) and either the protection it was
reserved with allows both writing and running code (private memory, or
mapped memory that is not copy-on-write), or it may run code but not be
written and one of its pages was written all the same (the page's dirty
bit), which is how code written in from another process shows. That is where code that a
loader did not put is usually found; it is a lead, not a verdict (JIT
compilers make such regions too). Nothing here guesses: a VAD that is
not in the captured memory ends that branch of the tree, and the count of
branches left unread is given.
"""

from . import memproc, memvirt
from .memhandle import _Objects
from .memmod import _check, _string, not_a_name

MAX_REGIONS = 1 << 18
MAX_DEPTH = 256
PAGE = 0x1000
PREVIEW = 64
# Pages in memory checked in one region before giving up on it; a region
# not checked to the end is reported.
MAX_CHECK_PAGES = 1 << 16

# The documented page protection constants (winnt.h), as MmProtectToValue
# gives them.
PAGE_NAMES = (
    (0x01, "PAGE_NOACCESS"), (0x02, "PAGE_READONLY"),
    (0x04, "PAGE_READWRITE"), (0x08, "PAGE_WRITECOPY"),
    (0x10, "PAGE_EXECUTE"), (0x20, "PAGE_EXECUTE_READ"),
    (0x40, "PAGE_EXECUTE_READWRITE"), (0x80, "PAGE_EXECUTE_WRITECOPY"),
)
PAGE_MODIFIERS = ((0x100, "PAGE_GUARD"), (0x200, "PAGE_NOCACHE"),
                  (0x400, "PAGE_WRITECOMBINE"))


def protection_name(value):
    """'PAGE_EXECUTE_READWRITE' etc. for a protection value; several
    names joined with '|' when modifiers are set; None for 0."""
    if not value:
        return None
    names = [n for bit, n in PAGE_NAMES if value & bit]
    names += [n for bit, n in PAGE_MODIFIERS if value & bit]
    rest = value & ~0x7FF
    if rest or not names:
        names.append("0x%X" % (rest or value))
    return "|".join(names)


class _Tree:
    """The VAD tree of one process, read through its own address space."""

    def __init__(self, r, kernel, layout):
        self.r = r
        self.layout = layout
        t = layout["types"]
        self.short = t.get("_MMVAD_SHORT", {}).get("fields", {})
        self.node = None
        if "VadNode" in self.short:
            self.node = self.short["VadNode"]["offset"]
        self.protect = None
        if "MmProtectToValue" in layout["symbols"]:
            self.protect = r.paging.canonical(
                kernel["base"] + layout["symbols"]["MmProtectToValue"])
        self.objects = _Objects(r, kernel, layout)
        ref = t.get("_EX_FAST_REF", {}).get("fields", {}).get("RefCnt")
        self.ref_mask = ~((1 << ref["bits"][1]) - 1) if ref and \
            "bits" in ref else ~0

    def root(self, ep):
        """The root VAD's address, 0 for none, or None if not readable."""
        r = self.r
        f = r.field("_EPROCESS", "VadRoot")
        if f is None:
            return None
        at = ep + f["offset"]
        if f["type"] == "_RTL_AVL_TREE":
            return r.value(at, "_RTL_AVL_TREE", "Root")
        if f["type"] == "_MM_AVL_TABLE":
            node = at + r.offset("_MM_AVL_TABLE", "BalancedRoot")
            return r.value(node, "_MMADDRESS_NODE", "RightChild")
        return r.pointer(at)

    def children(self, vad):
        r = self.r
        if self.node is not None:
            at = vad + self.node
            return (r.value(at, "_RTL_BALANCED_NODE", "Left"),
                    r.value(at, "_RTL_BALANCED_NODE", "Right"))
        return (r.value(vad, "_MMVAD_SHORT", "LeftChild"),
                r.value(vad, "_MMVAD_SHORT", "RightChild"))

    def walk(self, root):
        """VAD addresses in address order, the count of tree links that
        could not be followed (not in the captured memory), and the count
        not followed because no real tree has them (back to a VAD already
        read, to memory that holds something else, to a region of another
        tree, or deeper or more than Windows makes)."""
        r = self.r
        out, unread, odd, seen = [], 0, 0, set()
        # With each: the VAD it was reached from, and the addresses that
        # leaves for it (lower ones are on the left, higher on the right).
        stack = [(root, 0, None, 0, 1 << 64)]
        while stack:
            vad, depth, above, low, high = stack.pop()
            if depth is None:
                out.append(vad)
                continue
            if not vad:
                continue
            vad = r.paging.canonical(vad)
            if vad in seen or depth > MAX_DEPTH or \
                    len(seen) >= MAX_REGIONS:
                odd += 1
                continue
            seen.add(vad)
            start, end = self.span(vad)
            if not self.possible(vad) or (
                    above and start is not None and
                    not low <= start <= end < high and
                    self.elsewhere(vad, above, root)):
                odd += 1
                continue
            left, right = self.children(vad)
            if left is None or right is None:
                unread += 1
                continue
            if start is None:
                start, end = high, low - 1
            stack.append((right, depth + 1, vad, max(low, end + 1), high))
            stack.append((vad, None, None, 0, 0))
            stack.append((left, depth + 1, vad, low, min(high, start)))
        return out, unread, odd

    def elsewhere(self, vad, above, root):
        """Whether this VAD, reached from `above`, hangs from the root of
        another tree. The memory of a freed region may by now hold one of
        another process, whose tree would then be listed as this one's."""
        r = self.r
        if self.node is None or \
                r.field("_RTL_BALANCED_NODE", "ParentValue") is None:
            return False
        for n in range(MAX_DEPTH):
            up = r.value(vad + self.node, "_RTL_BALANCED_NODE",
                         "ParentValue")
            if up is None:
                return False
            if not up & ~7:
                return vad != r.paging.canonical(root)
            vad = r.paging.canonical(up & ~7)
            if n == 0 and vad == above:
                return False
        return False

    def possible(self, vad):
        """Whether this can be a region. A link can lead to memory that has
        been given to something else since: then the mark the kernel put in
        front of it is not a region's, and the addresses are ones no region
        has. Either alone is not enough to leave a region out."""
        tag = self.tag(vad)
        if tag is None or tag.startswith("Vad"):
            return True
        start, end = self.span(vad)
        return start is None or (0 < start < end and
                                 not self.r.paging.in_kernel(end))

    def flags(self, vad):
        r = self.r
        u = vad + r.offset("_MMVAD_SHORT", "u")
        out = {}
        for name in ("Protection", "PrivateMemory", "VadType", "ImageMap",
                     "CommitCharge", "MemCommit"):
            out[name] = r.value(u, "_MMVAD_FLAGS", name)
        if out["CommitCharge"] is None and \
                r.field("_MMVAD_SHORT", "u1") is not None and \
                r.field("_MMVAD_FLAGS1", "CommitCharge") is not None:
            u1 = vad + r.offset("_MMVAD_SHORT", "u1")
            out["CommitCharge"] = r.value(u1, "_MMVAD_FLAGS1",
                                          "CommitCharge")
            out["MemCommit"] = r.value(u1, "_MMVAD_FLAGS1", "MemCommit")
        for name in ("CommitCharge", "MemCommit"):      # Windows 11 24H2
            if out[name] is None and r.field("_MMVAD_SHORT", name):
                out[name] = r.value(vad, "_MMVAD_SHORT", name)
        return out

    def protection(self, index):
        if index is None or self.protect is None:
            return None
        return self.r.unsigned(self.protect + 4 * index, 4)

    def span(self, vad):
        r = self.r
        start = r.value(vad, "_MMVAD_SHORT", "StartingVpn")
        end = r.value(vad, "_MMVAD_SHORT", "EndingVpn")
        if start is None or end is None:
            return None, None
        hi = r.value(vad, "_MMVAD_SHORT", "StartingVpnHigh")
        if hi:
            start |= hi << 32
        hi = r.value(vad, "_MMVAD_SHORT", "EndingVpnHigh")
        if hi:
            end |= hi << 32
        return start * PAGE, (end + 1) * PAGE - 1

    def tag(self, vad):
        """The pool tag in front of the VAD ('VadS', 'Vad ', 'VadF'...),
        or None if not readable."""
        t = self.layout["types"].get("_POOL_HEADER")
        if not t or self.r.field("_POOL_HEADER", "PoolTag") is None:
            return None
        data = self.r.raw(vad - t["size"] +
                          self.r.offset("_POOL_HEADER", "PoolTag"), 4)
        if data is None:
            return None
        return data.decode("latin-1")

    def control_area(self, vad):
        r = self.r
        if r.field("_MMVAD", "Subsection") is not None:
            sub = r.value(vad, "_MMVAD", "Subsection")
            if not sub:
                return None
            return r.value(r.paging.canonical(sub), "_SUBSECTION",
                           "ControlArea")
        if r.field("_MMVAD", "ControlArea") is not None:
            return r.value(vad, "_MMVAD", "ControlArea")
        return None

    def file(self, vad):
        """(the mapped file's name, its file object's address), or (None,
        None): the section's control area, its file object (checked to be
        one), the file object's name."""
        r = self.r
        ca = self.control_area(vad)
        if not ca:
            return None, None
        ca = r.paging.canonical(ca)
        fo = r.value(ca, "_CONTROL_AREA", "FilePointer")
        if not fo:
            return None, None
        f = r.field("_CONTROL_AREA", "FilePointer")
        if f and f["type"] == "_EX_FAST_REF":
            fo &= self.ref_mask
        fo = r.paging.canonical(fo)
        if self.objects.type_name(self.objects.header_of(fo)) != "File":
            return None, None
        name = _string(r, fo + r.offset("_FILE_OBJECT", "FileName"))
        return None if not_a_name(name) else name, fo


def _mapped_pages(paging, start, end):
    """The addresses of a region's pages that are in memory, in order.
    Regions can be terabytes of which almost nothing is mapped, so the page
    tables are followed instead of trying every address."""
    for va, _pa, length, _state in paging.walk(start, end + 1):
        for off in range(0, length, PAGE):
            yield va + off


def _why_suspicious(paging, value, private, start, end):
    """("writable", None) for a region reserved writable and executable
    (EXECUTE_READWRITE; for private memory EXECUTE_WRITECOPY too);
    ("written", page) for one reserved executable but not writable whose
    page was written all the same (the page entry's dirty bit: how code
    put there through another process's write access shows); else
    (None, None)."""
    if value is None:
        return None, None
    if value & 0x40 or (private and value & 0x80):
        return "writable", None
    if value & 0x30 and not value & 0xCC:
        for n, va in enumerate(_mapped_pages(paging, start, end)):
            if n >= MAX_CHECK_PAGES:
                return "unchecked", None
            if paging.dirty(va):
                return "written", va
    return None, None


def _has_content(r, start, end):
    """(True if a captured page of the region is not all zeros, True if
    every captured page needed for that answer was checked)."""
    for n, va in enumerate(_mapped_pages(r.paging, start, end)):
        if n >= MAX_CHECK_PAGES:
            return False, False
        data = r.raw(va, PAGE)
        if data is not None and data.count(0) != PAGE:
            return True, True
    return False, True


def process_regions(phys, ident, layout, process):
    """The memory regions one process (as memproc lists it) has
    reserved, in address order, and those that may hold injected code:
    {"regions": [...], "suspicious": [...], "findings": [...]} or with
    "unavailable": reason."""
    kernel = _check(ident, layout)
    empty = {"regions": [], "suspicious": [], "findings": []}
    if r_missing(layout):
        return dict(empty, unavailable="This build's layout has no memory "
                    "region (VAD) structures.")
    if not process.get("eprocess") or not process.get("dtb"):
        return dict(empty, unavailable="The process object or its page "
                    "tables are not known.")
    # The VADs are kernel memory, read through the kernel's own tables
    # (an exiting process's may no longer map them); the regions' pages
    # through the process's.
    kr = memproc._Reader(memvirt.Paging(phys, int(ident["dtb"], 16),
                                        ident["mode"]), layout)
    paging = memvirt.Paging(phys, int(process["dtb"], 16), ident["mode"])
    r = memproc._Reader(paging, layout)
    tree = _Tree(kr, kernel, layout)
    ep = int(process["eprocess"], 16)
    root = tree.root(ep)
    if root is None:
        return dict(empty, unavailable="The process object (0x%X) is not "
                    "in the captured memory." % ep)
    if not root:
        return dict(empty, unavailable="The process has no memory regions "
                    "(it had exited, or is a kernel process).")
    findings = []
    if tree.protect is None:
        findings.append("This build's symbols give no MmProtectToValue, so "
                        "protections are shown as the kernel's index only.")
    vads, unread, odd = tree.walk(root)
    regions, suspicious, unchecked = [], [], []
    for vad in vads:
        start, end = tree.span(vad)
        if start is None:
            unread += 1
            continue
        fl = tree.flags(vad)
        value = tree.protection(fl["Protection"])
        private = fl["PrivateMemory"]
        commit = fl["CommitCharge"]
        if commit is not None and commit > (end + 1 - start) // PAGE:
            commit = None       # a mark of the kernel's own, not a number
        reg = {
            "vad": "0x%X" % vad,
            "start": "0x%X" % start,
            "end": "0x%X" % end,
            "tag": tree.tag(vad),
            "protection": protection_name(value),
            "protection_index": fl["Protection"],
            "private": None if private is None else bool(private),
            "vad_type": fl["VadType"],
            "commit": commit,
        }
        name, fo = (None, None) if private else tree.file(vad)
        reg["file"] = name
        reg["file_object"] = None if fo is None else "0x%X" % fo
        regions.append(reg)
        reason, dirty = _why_suspicious(paging, value, private, start, end)
        if reason is None:
            continue
        if reason == "unchecked":
            unchecked.append(reg["start"])
            continue
        content, whole = _has_content(r, start, end)
        if not content:
            if not whole:
                unchecked.append(reg["start"])
            continue
        head = r.raw(start, PREVIEW)
        suspicious.append(dict(reg, reason=reason,
                               written_page=None if dirty is None
                               else "0x%X" % dirty,
                               bytes=None if head is None else head.hex(),
                               mz=None if head is None
                               else head[:2] == b"MZ",
                               checked_whole=whole))
    if unread:
        findings.append(
            "%d part(s) of this process's region tree are not in the "
            "captured memory; the regions under them are not listed."
            % unread)
    if odd:
        findings.append(
            "%d link(s) of this process's region tree lead back to a region "
            "already read, to something that is not a region or is one of "
            "another process, or further than any real tree goes; they were "
            "not followed, and regions may be missing here. A tree looks like "
            "this when it was changing while the memory was captured, or "
            "when it is damaged or was altered." % odd)
    if unchecked:
        findings.append(
            "%d region(s) that may run code hold more pages than Strata "
            "checks (%d each), and nothing was found in those checked: %s. "
            "They are not listed as possible injected code, but were not "
            "ruled out." % (len(unchecked), MAX_CHECK_PAGES,
                            ", ".join(unchecked[:8]) +
                            (" ..." if len(unchecked) > 8 else "")))
    if paging.reused_tables:
        findings.append(
            "%d page table(s) of this process hold other data now, so what "
            "was at the addresses under them is not known and is not read. "
            "They were reused while the memory was captured."
            % len(paging.reused_tables))
    if len(vads) >= MAX_REGIONS:
        findings.append("Stopped after %d regions." % MAX_REGIONS)
    return {"regions": regions, "suspicious": suspicious,
            "findings": findings}


def r_missing(layout):
    t = layout["types"]
    return "_MMVAD_SHORT" not in t or "_MMVAD_FLAGS" not in t or \
        "VadRoot" not in t.get("_EPROCESS", {}).get("fields", {})
