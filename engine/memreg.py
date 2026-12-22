"""Windows registry hives in a memory image, read through the kernel's own
structures with the exact build's layout (engine/kernelsyms.py).

The kernel keeps every loaded hive (_CMHIVE) on a list headed at
CmpHiveListHead; it is walked as the process list is (memproc.walk_list):
each link checked both ways, a break reported where it is. Each hive's
names, its base block (the copy of the file's first 4 KB header) and its
cell map are read. The cell map turns a cell index (an offset into the
hive's bins) into the memory that holds it: a directory of 1024 tables of
512 entries, one entry per 4 KB of hive, indexed by bits 30-21 and 20-12
of the cell index; bit 31 picks the stable (on-disk) or volatile storage.

Since Windows 10 1803 most hive bins are mapped in the Registry process's
own address space, not the kernel's; the bins are then read there (the
kernel's half of the address space is the same in every process).

read_hive() rebuilds the stable part of a hive as a file image: the base
block, then the bins page by page; and the volatile part (keys that live
only in memory) alongside it. A page whose memory was not captured is
left as zeros and listed, never filled in from anywhere else.
"""

import struct

from . import memproc, memvirt
from .memmod import _check, _string

MAX_HIVES = 1 << 12
HIVE_SIGNATURE = 0xBEE0BEE0
PAGE = 0x1000
MAX_HIVE = 1 << 31
TABLE_SPAN = 512 * PAGE         # hive bytes one cell map table covers
# A rebuilt hive bigger than SPARSE_HIVE is refused when fewer than one in
# SPARSE_RATIO of its pages were in memory.
SPARSE_HIVE = 256 << 20
SPARSE_RATIO = 256


class _Hives:

    def __init__(self, phys, ident, layout):
        self.kernel = _check(ident, layout)
        self.layout = layout
        self.paging = memvirt.Paging(phys, int(ident["dtb"], 16),
                                     ident["mode"])
        self.r = memproc._Reader(self.paging, layout)
        self.phys = phys
        self.ident = ident
        self._bins = None

    def bins_reader(self):
        """The reader for hive bins: the Registry process's address space
        where there is one, else the kernel's."""
        if self._bins is None:
            self._bins = (self.r, None)
            try:
                procs = memproc.active_processes(
                    self.phys, self.ident, self.layout)["processes"]
            except memproc.ProcessListError:
                procs = []
            for p in procs:
                if p.get("name") == "Registry" and p.get("dtb"):
                    paging = memvirt.Paging(self.phys, int(p["dtb"], 16),
                                            self.ident["mode"])
                    self._bins = (memproc._Reader(paging, self.layout),
                                  p.get("pid"))
                    break
        return self._bins


def _dual(r, hhive, index):
    """The address of _HHIVE.Storage[index] (a _DUAL)."""
    f = r.field("_HHIVE", "Storage")
    size = r.layout["types"]["_DUAL"]["size"]
    return hhive + f["offset"] + index * size


def _entry_address(r, entry):
    """The memory address a cell map entry gives for its 4 KB of hive."""
    if r.field("_HMAP_ENTRY", "PermanentBinAddress"):
        pba = r.value(entry, "_HMAP_ENTRY", "PermanentBinAddress")
        off = r.value(entry, "_HMAP_ENTRY", "BlockOffset")
        if pba is None or off is None:
            return None
        if not pba & ~0xF:
            return 0
        return r.paging.canonical((pba & ~0xF) + off)
    v = r.value(entry, "_HMAP_ENTRY", "BlockAddress")
    return None if v is None else (r.paging.canonical(v) if v else 0)


def _map_table(r, dual, cell):
    """The cell map table covering hive offset `cell` (within one storage),
    0 if the map has none, None if the map is not in memory."""
    m = r.value(dual, "_DUAL", "Map")
    if m is None:
        return None
    if not m:
        return 0
    m = r.paging.canonical(m)
    d = r.field("_HMAP_DIRECTORY", "Directory")
    return r.pointer(m + d["offset"] + ((cell >> 21) & 0x3FF) * r.ptr)


def _map_entry(r, table, cell):
    """The address holding hive offset `cell`, by its map table's entry."""
    t = r.field("_HMAP_TABLE", "Table")
    esize = r.layout["types"]["_HMAP_ENTRY"]["size"]
    at = _entry_address(r, table + t["offset"] +
                        ((cell >> 12) & 0x1FF) * esize)
    if not at:
        return at
    return at + (cell & 0xFFF)


def _base_block(r, hhive):
    bb = r.value(hhive, "_HHIVE", "BaseBlock")
    if not bb:
        return None, None
    bb = r.paging.canonical(bb)
    out = {"address": "0x%X" % bb}
    sig = r.value(bb, "_HBASE_BLOCK", "Signature")
    if sig is None:
        out["note"] = "The base block is not in the captured memory."
        return bb, out
    out["signature_ok"] = sig == 0x66676572          # "regf"
    out["seq1"] = r.value(bb, "_HBASE_BLOCK", "Sequence1")
    out["seq2"] = r.value(bb, "_HBASE_BLOCK", "Sequence2")
    out["written"] = memproc.filetime(
        r.value(bb, "_HBASE_BLOCK", "TimeStamp"))
    out["length"] = r.value(bb, "_HBASE_BLOCK", "Length")
    f = r.field("_HBASE_BLOCK", "FileName")
    if f:
        raw = r.raw(bb + f["offset"], f["size"])
        if raw is not None:
            out["file_name"] = raw.decode("utf-16-le", "replace") \
                .split("\0", 1)[0]
    return bb, out


def _hive(h, cm):
    r = h.r
    hhive = cm + r.offset("_CMHIVE", "Hive")
    sig = r.value(hhive, "_HHIVE", "Signature")
    t = "_CMHIVE"
    out = {"cmhive": "0x%X" % cm,
           "signature_ok": sig == HIVE_SIGNATURE if sig is not None
           else None}
    for key, field in (("path", "FileFullPath"), ("user_path",
                                                    "FileUserName"),
                       ("root_path", "HiveRootPath")):
        f = r.field(t, field)
        out[key] = _string(r, cm + f["offset"]) if f else None
    out["name"] = next((out[k] for k in ("path", "user_path", "root_path")
                        if out.get(k)), None)
    if not out["signature_ok"]:
        return out
    _bb, out["base_block"] = _base_block(r, hhive)
    stable = r.value(_dual(r, hhive, 0), "_DUAL", "Length")
    volatile = r.value(_dual(r, hhive, 1), "_DUAL", "Length")
    out["stable_size"] = stable
    out["volatile_size"] = volatile
    return out


def hive_list(phys, ident, layout):
    """The loaded hives, in list order: {"hives": [...], "findings": [...],
    "list_head"}."""
    h = _Hives(phys, ident, layout)
    if "CmpHiveListHead" not in layout["symbols"]:
        raise memproc.ProcessListError(
            "This build's symbols give no CmpHiveListHead.")
    for s in ("_CMHIVE", "_HHIVE", "_DUAL"):
        if s not in layout["types"]:
            raise memproc.ProcessListError(
                "This build's layout has no %s." % s)
    head = h.paging.canonical(h.kernel["base"] +
                              layout["symbols"]["CmpHiveListHead"])
    if h.r.pointer(head) is None:
        raise memproc.ProcessListError(
            "The hive list head (CmpHiveListHead, 0x%X) is not in the "
            "captured memory." % head)
    links = h.r.offset("_CMHIVE", "HiveList")
    entries, findings = memproc.walk_list(h.r, head, MAX_HIVES, "hives")
    out = []
    for at, direction in entries:
        hv = _hive(h, at - links)
        hv["reached"] = direction
        if hv["signature_ok"] is False:
            findings.append("The hive object at %s does not carry the hive "
                            "signature; its details are not read."
                            % hv["cmhive"])
        out.append(hv)
    reader, pid = h.bins_reader()
    for hv in out:
        if hv.get("signature_ok") and hv.get("stable_size") is not None:
            present, total = _coverage(reader, int(hv["cmhive"], 16),
                                       hv["stable_size"])
            hv["pages_present"], hv["pages_total"] = present, total
    return {"hives": out, "findings": findings, "list_head": "0x%X" % head,
            "registry_pid": pid}


def _pages(reader, cmhive, size, storage=0):
    """(hive offset, address or 0/None) for each 4 KB of one storage
    (0 stable, 1 volatile)."""
    hhive = cmhive + reader.offset("_CMHIVE", "Hive")
    dual = _dual(reader, hhive, storage)
    end = min(size, MAX_HIVE) & ~0xFFF
    for first in range(0, end, TABLE_SPAN):
        table = _map_table(reader, dual, first)
        for cell in range(first, min(first + TABLE_SPAN, end), PAGE):
            yield cell, _map_entry(reader, table, cell) if table else table


def _storage(reader, cmhive, size, storage=0):
    """One storage's bytes, zeros where a page was not in memory, up to the
    last page that was, and the offsets of every page that was not. The
    recorded size is not trusted with memory: a damaged one can say 2 GB
    for a hive of a few pages."""
    found, missing = [], []
    for cell, at in _pages(reader, cmhive, size, storage):
        data = reader.raw(at, PAGE) if at else None
        if data is None:
            missing.append(cell)
        else:
            found.append((cell, data))
    end = found[-1][0] + PAGE if found else 0
    if end > SPARSE_HIVE and len(found) * PAGE * SPARSE_RATIO < end:
        raise memproc.ProcessListError(
            "The hive at 0x%X says its size is %d bytes, but only %d of its "
            "4 KB pages are in memory, one of them %d bytes in. Its cell "
            "map is damaged, or too little of it was captured to rebuild "
            "it." % (cmhive, size, len(found), end - PAGE))
    out = bytearray(end)
    for cell, data in found:
        out[cell:cell + PAGE] = data
    return bytes(out), missing


def _coverage(reader, cmhive, size):
    present = total = 0
    for _cell, at in _pages(reader, cmhive, size):
        total += 1
        if at and reader.raw(at, PAGE) is not None:
            present += 1
    return present, total


KEY_HIVE_ENTRY = 0x4


def root_keys(data, missing=()):
    """Cell offsets of the allocated key cells flagged KEY_HIVE_ENTRY
    (the hive's root key) in a hive file image whose first 4 KB is the
    base block; bins on pages in `missing` are skipped."""
    gone = set(missing)
    found = []
    pos = PAGE
    while pos + 32 <= len(data):
        if (pos - PAGE) in gone or data[pos:pos + 4] != b"hbin":
            pos += PAGE
            continue
        size = struct.unpack_from("<I", data, pos + 8)[0]
        if size < PAGE or size % PAGE or pos + size > len(data):
            pos += PAGE
            continue
        end = pos + size
        if any((p - PAGE) in gone for p in range(pos, end, PAGE)):
            pos = end
            continue
        at = pos + 32
        while at + 8 <= end:
            length = struct.unpack_from("<i", data, at)[0]
            if length == 0 or abs(length) % 8 or at + abs(length) > end:
                break
            if length < 0 and abs(length) >= 0x50 and \
                    data[at + 4:at + 6] == b"nk" and \
                    struct.unpack_from("<H", data, at + 6)[0] & KEY_HIVE_ENTRY:
                found.append(at - PAGE)
            at += abs(length)
        pos = end
    return found


def read_hive(phys, ident, layout, cmhive):
    """The stable part of one hive as a file image (bytes), with the list
    of hive offsets whose 4 KB were not in memory: {"data", "missing",
    "base_block_from_memory", "root_cell", "root_source", ...}. Without
    the base block the root key comes from the kernel's root key control
    block ("kernel") or, failing that, from the one key cell flagged as
    the hive's root ("flag"); "root_cell" is None if neither gives one."""
    h = _Hives(phys, ident, layout)
    cm = int(cmhive, 16)
    r = h.r
    hhive = cm + r.offset("_CMHIVE", "Hive")
    if r.value(hhive, "_HHIVE", "Signature") != HIVE_SIGNATURE:
        raise memproc.ProcessListError(
            "There is no hive at %s (no hive signature)." % cmhive)
    size = r.value(_dual(r, hhive, 0), "_DUAL", "Length") or 0
    bb, _info = _base_block(r, hhive)
    head = r.raw(bb, PAGE) if bb else None
    reader, _pid = h.bins_reader()
    bins, missing = _storage(reader, cm, size)
    data = (head if head is not None else bytes(PAGE)) + bins
    # The volatile storage: keys that exist only while the system runs
    # (cell indexes with bit 31 set), never written to the hive file.
    vsize = r.value(_dual(r, hhive, 1), "_DUAL", "Length") or 0
    volatile, vmissing = _storage(reader, cm, vsize, 1)
    root = None
    if head is None:
        # The kernel's own record of the hive's root key: its control
        # block's cell.
        kcb = r.value(cm, "_CMHIVE", "RootKcb")
        if kcb:
            root = r.value(r.paging.canonical(kcb),
                           "_CM_KEY_CONTROL_BLOCK", "KeyCell")
        source = "kernel" if root is not None else None
        if root is None:
            # Newer Windows leaves that pointer empty. The hive format
            # itself marks its root key (the KEY_HIVE_ENTRY flag); use it
            # only when exactly one key in the captured bins carries it.
            found = root_keys(data, missing)
            if len(found) == 1:
                root, source = found[0], "flag"
    else:
        source = "base block"
    return {"data": data, "missing": missing,
            "base_block_from_memory": head is not None, "root_cell": root,
            "root_source": source,
            "stable_size": size, "volatile": volatile,
            "volatile_missing": vmissing}
