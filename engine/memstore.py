"""Pages Windows keeps compressed in memory (Windows 10 and later).

Since Windows 10, a page that leaves a process's working set can be
compressed into the store manager's store instead of going to the page file.
The page table entry then looks like a page file entry. Its page file number
is the store's "virtual" page file, and its offset is the page's key in the
store. The compressed bytes live in the user address space of the
MemCompression process. Without reading the store, those pages are simply
missing; on a busy machine they are a large part of what processes held.

Two kinds of facts are used, and they are kept apart:

  * From the kernel's public symbols, for the exact build
    (engine/kernelsyms.py):
    - SmGlobals, the store manager's global object;
    - which page file is the virtual store (MiSystemPartition, then
      _MMPAGING_FILE.VirtualStorePagefile);
    - the mask Windows adds to the offsets of pages that are not in memory
      (MiState, then _MI_HARDWARE_STATE.InvalidPteMask).
  * From engine/storetables.json: the offsets inside the store manager's
    own structures, which Microsoft's public symbols do not define. That
    table is keyed to the exact kernel build, and every entry was checked
    on memory from a machine running that build. A build that is not in
    the table is not read; offsets are never borrowed from another build.
    Everything read through it carries that label.

How one page is read, given its entry's key (page file number in the top
four bits, offset below; Windows 11 24H2 and later key by the offset
alone, "key_has_page_file": false in the table):
  1. The global key-to-store tree gives the store's index. (On Windows 11
     24H2 and later the symbol SmGlobals holds a pointer into a pool
     allocation that holds the rest; the table's "moved" says where.)
  2. A two-level array in SmGlobals gives the store.
  3. The store's own tree gives the page's region key.
  4. Chunk metadata gives the page record: where the page starts in its
     region, and its compressed size. A record may redirect to another
     region key.
  5. The region pointer array gives the region's address in MemCompression.
  6. The bytes there are decompressed with the build's algorithm: Xpress
     (plain LZ77, [MS-XCA] 2.4) on Windows 10, LZ4 blocks on Windows 11
     24H2 and later.

A page counts only when:
  * the store's owner is the MemCompression process found in this image;
  * on builds whose store records its algorithm, it says Xpress;
  * the data decompresses to exactly one 4096-byte page (a stored size of
    4096 means the page was kept uncompressed).
Anything else is a reason the page was not read, and the reasons are
counted.
"""

import json
import os
import struct
import threading
from collections import Counter, OrderedDict

from . import lzxpress, memvirt, snappy

HERE = os.path.dirname(os.path.abspath(__file__))
DECOMPRESS = {"xpress": lzxpress.decompress_plain,
              "lz4": snappy.lz4_block_decompress}
TABLE_PATH = os.path.join(HERE, "storetables.json")
PAGE = 0x1000
XPRESS = 3
REDIRECT = 0xFFFFFFFF
MAX_REDIRECTS = 32
MAX_TREE_DEPTH = 8
SM_GLOBALS = ("SmGlobals", "?SmGlobals@@3U_SM_GLOBALS@@A")
LABEL = ("Pages read from Windows' compressed store, with offsets Strata "
         "keeps for this exact kernel build, checked against memory from a "
         "machine running it. Microsoft's public symbols do not define the "
         "store's structures, so these offsets are not from Microsoft's "
         "symbols.")
REASONS = {
    "key": "not in the store's index",
    "store": "its store could not be read",
    "owner": "its store does not belong to the MemCompression process",
    "algorithm": "its store does not use Xpress compression",
    "record": "its page record could not be read",
    "region": "its compressed data's region could not be found",
    "resident": "its compressed data was itself not in memory (most often "
                "in the page file)",
    "decompress": "its compressed data did not decompress to one page",
}


def load_table(path=TABLE_PATH):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _symbol(layout, names):
    syms = layout.get("symbols", {})
    for n in names:
        if n in syms:
            return syms[n]
    return None


def _field(layout, struct_name, field):
    return layout.get("types", {}).get(struct_name, {}) \
        .get("fields", {}).get(field)


class Store:
    """The compressed store of one memory image: owns(entry) says whether a
    page table entry names a page in it, page(key) reads that page."""

    def __init__(self, phys, ident, layout, procs, table=None):
        self.why_not = None
        self.misses = Counter()
        self.read_ok = 0
        self._cache = OrderedDict()
        self._lock = threading.Lock()
        try:
            self._setup(phys, ident, layout, procs,
                        table if table is not None else load_table())
        except _NotRead as exc:
            self.why_not = str(exc)

    # --- finding the store -------------------------------------------------

    def _setup(self, phys, ident, layout, procs, table):
        kernel = (ident or {}).get("kernel")
        if not kernel or not layout:
            raise _NotRead("The kernel's exact build and its structure "
                           "layout are needed to find the compressed store.")
        self.mode = ident["mode"]
        build = table.get("builds", {}).get(kernel["symbol_key"])
        sm_rva = _symbol(layout, SM_GLOBALS)
        if sm_rva is None:
            raise _NotRead("This kernel build has no compressed store "
                           "(its symbols name no SmGlobals).")
        if build is None:
            raise _NotRead(
                "This kernel build (%s) has a compressed store, but its "
                "layout is not in Strata's store table, so pages compressed "
                "in memory are not read. Offsets are never borrowed from "
                "another build." % kernel["symbol_key"])
        if build.get("mode") != self.mode or \
                build.get("compression") not in DECOMPRESS:
            raise _NotRead("The store table's entry for this build is for "
                           "another processor mode or compression.")
        self.build = build
        self.label = build.get("label")
        sw = _field(layout, "_MMPTE_SOFTWARE", "PageFileLow"), \
            _field(layout, "_MMPTE_SOFTWARE", "PageFileHigh")
        if not all(f and f.get("bits") for f in sw):
            raise _NotRead("This build's layout does not say how it "
                           "records pages that are not in memory.")
        self.low, self.high = sw[0]["bits"], sw[1]["bits"]
        for name in ("Prototype", "Transition", "SwizzleBit"):
            f = _field(layout, "_MMPTE_SOFTWARE", name)
            setattr(self, "_" + name.lower(),
                    1 << f["bits"][0] if f and f.get("bits") else 0)
        base = kernel["base"]
        self.kernel = memvirt.Paging(phys, int(ident["dtb"], 16), self.mode)
        self.ptr = 8 if layout.get("pointer_size") == 8 else 4
        self.number = self._store_number(layout, base)
        self.invalid_mask = memvirt.invalid_pte_mask(phys, ident, layout)
        if self.invalid_mask is None:
            raise _NotRead("The kernel's mask for entries of pages not in "
                           "memory could not be read.")
        mc = [p for p in procs or ()
              if (p.get("name") or "").startswith("MemCompression")
              and str(p.get("ppid")) == "4" and p.get("dtb")]
        if len(mc) != 1:
            raise _NotRead("The MemCompression process, which holds the "
                           "compressed pages, is not among this image's "
                           "processes.")
        self.owner = int(mc[0]["eprocess"], 16)
        self.owner_pid = mc[0].get("pid")
        dtb = mc[0]["dtb"]
        self.holder = memvirt.Paging(
            phys, int(dtb, 16) if isinstance(dtb, str) else dtb, self.mode)
        self.sm_globals = base + sm_rva
        moved = build["sm_globals"].get("moved")
        if moved:
            # Windows 11 keeps most of SmGlobals in a pool allocation that
            # SmGlobals points into.
            at = self._ptr(self.sm_globals + moved["pointer"])
            if not at:
                raise _NotRead("The compressed store's globals could not be "
                               "found from SmGlobals in this image.")
            self.sm_globals = at - moved["back"]
        tree = self._ptr(self.sm_globals +
                         build["sm_globals"]["key_to_store_tree"])
        if not tree or tree & 0xFFF:
            raise _NotRead("The compressed store's index (in SmGlobals) "
                           "could not be read from this image.")
        self.key_tree = tree

    def _store_number(self, layout, base):
        part = _symbol(layout, ("MiSystemPartition",))
        vp = _field(layout, "_MI_PARTITION", "Vp")
        files = _field(layout, "_MI_VISIBLE_PARTITION", "PagingFile")
        num = _field(layout, "_MMPAGING_FILE", "PageFileNumber")
        virt = _field(layout, "_MMPAGING_FILE", "VirtualStorePagefile")
        if None in (part, vp, files, num, virt) or not num.get("bits") or \
                not virt.get("bits"):
            raise _NotRead("This build's symbols do not say which page "
                           "file is the compressed store.")
        at = base + part + vp["offset"] + files["offset"]
        raw = self.kernel.read_present(at, 16 * self.ptr)
        if raw is None:
            raise _NotRead("The kernel's list of page files could not be "
                           "read from this image.")
        found = []
        for i in range(16):
            pf = struct.unpack_from("<Q" if self.ptr == 8 else "<I", raw,
                                    i * self.ptr)[0]
            if not pf:
                continue
            b = self.kernel.read_present(pf + num["offset"], 4)
            if b is None:
                continue
            word = struct.unpack("<I", b)[0]
            if (word >> virt["bits"][0]) & 1:
                found.append((word >> num["bits"][0]) &
                             ((1 << num["bits"][1]) - 1))
        if len(found) != 1:
            raise _NotRead("The kernel's page files name %s virtual store; "
                           "it is not read." % ("no" if not found else
                                                "more than one"))
        return found[0]

    # --- reading -------------------------------------------------------------

    def _ptr(self, va, paging=None):
        d = (paging or self.kernel).read_present(va, self.ptr)
        if d is None:
            return None
        return struct.unpack("<Q" if self.ptr == 8 else "<I", d)[0]

    def owns(self, entry):
        """The store key of a page table entry that names a page in the
        compressed store, else None."""
        if self.why_not or entry & (1 | self._prototype | self._transition):
            return None
        number = (entry >> self.low[0]) & ((1 << self.low[1]) - 1)
        if number != self.number:
            return None
        offset = (entry >> self.high[0]) & ((1 << self.high[1]) - 1)
        if self._swizzlebit and not entry & self._swizzlebit:
            # Entries without the swizzle bit carry the kernel's invalid-
            # entry mask in their offset bits.
            offset &= ~(self.invalid_mask >> self.high[0])
        if not offset or offset == (1 << self.high[1]) - 1:
            # All ones names no page: Windows looks it up in the region
            # description (VAD) when it is touched.
            return None
        offset &= 0x0FFFFFFF
        # Windows 10 keys the store's index by page file number and offset;
        # Windows 11 24H2 and later by the offset alone.
        if self.build.get("key_has_page_file", True):
            return (number << 28) | offset
        return offset

    def _search(self, tree, key, depth=0):
        """The value stored under `key` in one of the store manager's
        B+ trees (a page per node: entry count, level, leaf flag, then
        sorted entries), or None."""
        if depth > MAX_TREE_DEPTH or not tree:
            return None
        node = self.kernel.read_present(tree, PAGE)
        if node is None:
            return None
        count, _level, leaf = struct.unpack_from("<HBB", node, 0)
        if self.ptr == 8:
            first, left, size = 16, struct.unpack_from("<Q", node, 8)[0], 16
        else:
            first, left, size = 8, struct.unpack_from("<I", node, 4)[0], 8
        if leaf:
            if count > (PAGE - first) // 8:
                return None
            lo, hi = 0, count
            while lo < hi:
                mid = (lo + hi) // 2
                k, v = struct.unpack_from("<II", node, first + 8 * mid)
                if k == key:
                    return v
                if k < key:
                    lo = mid + 1
                else:
                    hi = mid
            return None
        if count > (PAGE - first) // size:
            return None
        child = left
        fmt = "<IIQ" if self.ptr == 8 else "<II"
        for i in range(count):
            e = struct.unpack_from(fmt, node, first + size * i)
            if e[0] > key:
                break
            child = e[-1]
        return self._search(child, key, depth + 1)

    def page(self, key):
        """The 4096 bytes of the page stored under `key`, or None (the
        reason is counted in `misses`)."""
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return hit
        reason, data = self._read(key)
        with self._lock:
            if data is None:
                self.misses[reason] += 1
                return None
            self.read_ok += 1
            self._cache[key] = data
            if len(self._cache) > 512:
                self._cache.popitem(last=False)
        return data

    def _read(self, key):
        b = self.build
        v = self._search(self.key_tree, key)
        if v is None or v & 0x01000000:
            return "key", None
        index = v & 0x3FF
        size = b["sm_globals"]["store_metadata_size"]
        level2 = self._ptr(self.sm_globals + (index >> 5) * self.ptr)
        if not level2:
            return "store", None
        store = self._ptr(level2 + (index & 0x1F) * size)
        st = b["smkm_store"]
        raw = self.kernel.read_present(store, st["read_size"]) \
            if store else None
        if raw is None:
            return "store", None
        P = "<Q" if self.ptr == 8 else "<I"
        if struct.unpack_from(P, raw, st["owner_process"])[0] != self.owner:
            return "owner", None
        # Builds that keep the store's algorithm (Windows 10) must say
        # Xpress; Windows 11 24H2 and later have one algorithm, LZ4.
        if st.get("compression_algorithm") is not None and struct.unpack_from(
                "<H", raw, st["compression_algorithm"])[0] != XPRESS:
            return "algorithm", None
        rkey = self._search(struct.unpack_from(P, raw, st["pages_tree"])[0],
                            key)
        if rkey is None:
            return "key", None
        cm = st["chunk_metadata"]
        ptrs = [struct.unpack_from(P, raw, cm + i * self.ptr)[0]
                for i in range(st["chunk_ptr_count"])]
        bit_value, = struct.unpack_from("<I", raw, cm + st["chunk_bit_value"])
        per_mask, = struct.unpack_from("<I", raw,
                                       cm + st["chunk_records_mask"])
        rec_size, = struct.unpack_from("<I", raw,
                                       cm + st["chunk_record_size"])
        head, = struct.unpack_from("<I", raw, cm + st["chunk_header_size"])
        if bit_value & 0xFF >= 32:
            return "record", None
        record = None
        for _ in range(MAX_REDIRECTS + 1):
            enc = rkey >> (bit_value & 0xFF)
            if not enc:
                return "record", None
            which = enc.bit_length() - 1
            slot = (1 << which) ^ enc
            if which >= len(ptrs) or slot > 0x400 or not ptrs[which]:
                return "record", None
            array = self._ptr(ptrs[which] + 2 * self.ptr * slot)
            if not array:
                return "record", None
            record = self.kernel.read_present(
                array + head + rec_size * (rkey & per_mask), 8)
            if record is None:
                return "record", None
            rk, = struct.unpack_from("<I", record, 0)
            if rk != REDIRECT:
                break
            nxt, = struct.unpack_from("<I", record, 4)
            if nxt == rkey:
                return "record", None
            rkey = nxt
        else:
            return "record", None
        stored, = struct.unpack_from("<H", record, 4)
        length = PAGE if stored == PAGE else stored & 0xFFF
        index_shift = struct.unpack_from(
            "<I", raw, st["region_index_mask"])[0] & 0xFF
        size_mask, = struct.unpack_from("<I", raw, st["region_size_mask"])
        if index_shift >= 32:
            return "region", None
        array = struct.unpack_from(P, raw, st["region_ptr_array"])[0]
        region = self._ptr(array + (rk >> index_shift) * self.ptr) \
            if array else None
        if not region:
            return "region", None
        # The top bit and low 16 bits of the entry are state; regions are
        # 64 KiB aligned in MemCompression's user space.
        region &= 0x7FFFFFFFFFFF0000 if self.ptr == 8 else 0x7FFF0000
        if not region:
            return "region", None
        if length == 0:
            return None, bytes(PAGE)
        data = self.holder.read_present(region + ((rk & size_mask) << 4),
                                        length)
        if data is None:
            return "resident", None
        if length == PAGE:
            return None, data
        try:
            out = DECOMPRESS[b["compression"]](data, PAGE)
        except Exception:
            return "decompress", None
        if len(out) != PAGE:
            return "decompress", None
        return None, out

    def summary(self):
        """What was read and why the rest was not, for the examiner."""
        if self.why_not:
            return {"read": False, "why_not": self.why_not}
        return {"read": True, "label": LABEL, "build": self.label,
                "store_page_file": self.number,
                "memcompression_pid": self.owner_pid,
                "pages_read": self.read_ok,
                "not_read": {REASONS[k]: n for k, n in
                             sorted(self.misses.items())}}


class _NotRead(Exception):
    pass


def attach(phys, store):
    """Read pages in the compressed store through `store` (a Store, or
    None to stop) for every address space over this memory image."""
    phys.strata_store = store if store is not None and \
        not store.why_not else None
