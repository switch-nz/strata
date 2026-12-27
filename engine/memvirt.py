"""Virtual memory over a memory image: page tables, and which kernel the
image holds.

Three Intel paging modes, each read from the processor manuals' published
formats: x86 two-level paging (4 KiB and 4 MiB pages), PAE (2 MiB and
4 KiB), and x64 four-level paging (1 GiB, 2 MiB and 4 KiB). And ARM64's
four-level translation with a 4 KiB granule and 48-bit addresses (1 GiB
and 2 MiB blocks, 4 KiB pages), from the Arm Architecture Reference
Manual's VMSAv8-64 descriptor formats: bit 0 valid, bit 1 "table or page"
(clear at levels 1 and 2 for a block), output address bits 12-47. Windows
on ARM64 is read with one top-level table for both halves of the address
space, as on x64 (its self-referencing entry is in that table). Only valid
descriptors are read on ARM64: Windows' entries that are not valid (in
transition, in the page file, prototype) have an ARM64 layout of their own,
which is not read, so those pages are reported as not resident with that
reason.

Windows marks a page that has left a working set but whose physical page
has not yet been reused as "in transition" (not valid to the processor,
bit 11 set, bit 10 clear). Its data is still the page's data, so it is
read, as every Windows memory tool reads it, but each translation says
whether it went through a transition entry. Every other entry that is not
valid (in the page file, a prototype PTE, demand zero) is reported as not
resident with that reason; nothing is invented for it.

The kernel is identified from the image alone (docs/ROADMAP.md, Memory):
the CodeView record that the linker writes into ntoskrnl's debug directory
names the exact build of the kernel's symbols (PDB name, GUID and age).
A record counts only when it is reached through the page tables from a PE
image whose own debug directory points at it; a loose copy of the string
elsewhere in memory identifies nothing.
"""

import re
import struct
from collections import OrderedDict

PAGE = 0x1000

VALID = 1
PS = 1 << 7
DIRTY = 1 << 6
PROTO = 1 << 10
TRANS = 1 << 11

X64, PAE, X86, ARM64 = "x64", "pae", "x86", "arm64"

MODES = {
    X64: "x64 four-level paging",
    PAE: "x86 PAE paging",
    X86: "x86 two-level paging",
    ARM64: "ARM64 four-level translation (4 KiB granule)",
}

# The PE machine of the kernel each mode belongs to: a kernel image found
# through the page tables counts only for its own architecture.
KERNEL_MACHINE = {X64: 0x8664, ARM64: 0xAA64, PAE: 0x14C, X86: 0x14C}

# ARM64 descriptor: bit 1 set = table (levels 0-2) or page (level 3).
ARM_TABLE = 1 << 1

LOW_BITS = bytes(i & 15 for i in range(256))

KERNEL_PDBS = (b"ntkrnlmp.pdb", b"ntoskrnl.pdb", b"ntkrnlpa.pdb",
               b"ntkrpamp.pdb")

# Where Windows maps KUSER_SHARED_DATA in kernel space.
KUSER = {X64: 0xFFFFF78000000000, ARM64: 0xFFFFF78000000000,
         PAE: 0xFFDF0000, X86: 0xFFDF0000}

# A self-referencing top-level entry maps the page tables into kernel
# space. These are the indexes Windows uses: x64 picks one between 0x100
# and 0x1FE at boot (0x1ED before Windows 10 1607), 32-bit uses 0x300.
X64_SELF_RANGE = range(0x100, 0x1FF)


class Unavailable(Exception):
    """A virtual address that does not resolve to captured memory."""

    def __init__(self, va, reason, entry=None):
        super().__init__("0x%X: %s" % (va, reason))
        self.va = va
        self.reason = reason
        self.entry = entry


class PageFiles:
    """The machine's page files, given by the examiner, and how this
    kernel build records a page that went to one: the bit positions of
    PageFileLow (which page file) and PageFileHigh (which page in it) in
    _MMPTE_SOFTWARE, from the exact build's own symbols.

    Windows 10 and later set a bit of the kernel's invalid-entry mask
    (MiState.Hardware.InvalidPteMask, read from memory: see
    invalid_pte_mask) in every entry for a page not in memory, so that a
    processor never follows it (the L1 Terminal Fault mitigation), and keep
    that bit's real value in the entry's SwizzleBit. `invalid_mask` must be
    given for such builds. Builds with the Windows 8 InStore field are not
    read (no test image): `why_not` says so."""

    def __init__(self, files, layout, invalid_mask=None):
        self.files = dict(files)        # page file number -> reader
        sw = (layout or {}).get("types", {}).get("_MMPTE_SOFTWARE", {})
        fields = sw.get("fields", {})
        self.why_not = None
        self.low = self.high = None
        self.swizzle = 0
        self.invalid_mask = 0
        if not fields.get("PageFileLow") or not fields.get("PageFileHigh"):
            self.why_not = ("This kernel build's layout does not say how "
                            "it records pages in the page file.")
        elif "InStore" in fields:
            self.why_not = ("This Windows 8 build can keep pages in a "
                            "compressed store, recorded in a way Strata "
                            "does not read; its page file is not read.")
        elif "SwizzleBit" in fields and invalid_mask is None:
            self.why_not = ("This Windows build changes the entries of "
                            "pages not in memory with a mask the kernel "
                            "keeps in memory, and that mask could not be "
                            "read from this image; its page file is not "
                            "read.")
        else:
            self.low = fields["PageFileLow"]["bits"]
            self.high = fields["PageFileHigh"]["bits"]
            if "SwizzleBit" in fields:
                self.swizzle = 1 << fields["SwizzleBit"]["bits"][0]
                self.invalid_mask = invalid_mask

    def unswizzle(self, entry):
        """The entry as Windows means it: an entry whose SwizzleBit is
        clear did not have the invalid-entry mask's bits set."""
        if self.swizzle and not entry & self.swizzle:
            return entry & ~self.invalid_mask
        return entry

    def locate(self, entry):
        """(page file number, byte offset) the entry names, or None."""
        if self.why_not or entry & (VALID | PROTO | TRANS):
            return None
        entry = self.unswizzle(entry)
        number = (entry >> self.low[0]) & ((1 << self.low[1]) - 1)
        page = (entry >> self.high[0]) & ((1 << self.high[1]) - 1)
        # Page 0 is never used for a page. On builds that swizzle, page 1
        # is not a location either: it is named by hundreds of entries
        # within one address space on the public Windows 10 image, which a
        # page file slot (one page) cannot be.
        if page <= (1 if self.swizzle else 0) or \
                page == (1 << self.high[1]) - 1:
            # All ones: no location; Windows looks the page up in the
            # process's region description (VAD) when it is touched.
            return None
        return number, page * PAGE

    def read(self, number, offset, n):
        """Bytes from a page file, or None if that file was not given or
        is too short."""
        f = self.files.get(number)
        if f is None or offset + n > f.size:
            return None
        data = f.read_at(offset, n)
        return data if len(data) == n else None


def invalid_pte_mask(phys, ident, layout):
    """The kernel's invalid-entry mask (MiState.Hardware.InvalidPteMask)
    read from this memory image, 0 for a build without one, or None when
    the build has one but it could not be read."""
    types = (layout or {}).get("types", {})
    fields = types.get("_MMPTE_SOFTWARE", {}).get("fields", {})
    if "SwizzleBit" not in fields:
        return 0
    kernel = (ident or {}).get("kernel") or {}
    st = (layout or {}).get("symbols", {}).get("MiState")
    hw = types.get("_MI_SYSTEM_INFORMATION", {}).get("fields", {}) \
        .get("Hardware")
    mask = types.get("_MI_HARDWARE_STATE", {}).get("fields", {}) \
        .get("InvalidPteMask")
    if None in (st, hw, mask) or not kernel.get("base") or \
            not ident.get("dtb") or ident.get("mode") not in (X64, PAE):
        return None
    try:
        dtb = ident["dtb"]
        k = Paging(phys, int(dtb, 16) if isinstance(dtb, str) else dtb,
                   ident["mode"])
        raw = k.read_present(kernel["base"] + st + hw["offset"] +
                             mask["offset"], 8)
    except (Unavailable, ValueError, KeyError):
        return None
    return None if raw is None else struct.unpack("<Q", raw)[0]


def attach_invalid_mask(phys, layout, invalid_mask):
    """Tell every address space over this image how this build marks
    entries for pages not in memory (see PageFiles), so the reason given
    for such a page is right even without a page file."""
    sw = (layout or {}).get("types", {}).get("_MMPTE_SOFTWARE", {}) \
        .get("fields", {}).get("SwizzleBit")
    phys.strata_unswizzle = (1 << sw["bits"][0], invalid_mask) \
        if sw and invalid_mask else None


class PfnDatabase:
    """The kernel's page frame database (MmPfnDatabase, _MMPFN from the
    exact build's symbols), for one question: where in the page file is
    the copy of a page that is in transition but whose frame the image
    does not hold?

    A hibernation file leaves out pages on the standby list: they are
    clean copies of pages already written to the page file, which Windows
    can read again. An entry in transition still names their frame, and
    the frame's _MMPFN.OriginalPte says where the copy is. It is used only
    when that _MMPFN's PteAddress is the very entry that names the frame
    (read back through the kernel's tables) and OriginalPte is a page file
    entry; otherwise the page stays not read."""

    def __init__(self, phys, ident, layout):
        self.why_not = None
        types = (layout or {}).get("types", {})
        pfn = types.get("_MMPFN", {})
        f = pfn.get("fields", {})
        sym = (layout or {}).get("symbols", {}).get("MmPfnDatabase")
        kernel = (ident or {}).get("kernel") or {}
        if not all(n in f for n in ("PteAddress", "OriginalPte")) or \
                not pfn.get("size") or sym is None or \
                not kernel.get("base") or ident.get("mode") != X64:
            self.why_not = ("This build's layout does not describe the "
                            "page frame database.")
            return
        self.size = pfn["size"]
        self.pte_at = f["PteAddress"]["offset"]
        self.orig_at = f["OriginalPte"]["offset"]
        dtb = ident["dtb"]
        self.kernel = Paging(phys, int(dtb, 16) if isinstance(dtb, str)
                             else dtb, ident["mode"], pfn=False)
        raw = self.kernel.read_present(kernel["base"] + sym, 8)
        self.base = struct.unpack("<Q", raw)[0] if raw else None
        if not self.base:
            self.why_not = "The page frame database's address was not read."

    def original(self, frame, entry_pa, paging):
        """The OriginalPte of page `frame` if its _MMPFN says the entry at
        physical `entry_pa` names it, else None. The entry's address is a
        virtual one in the page tables' own mapping of themselves, which
        for user space is each process's own: `paging` is the address space
        the entry was met in (one that does not use this database)."""
        if self.why_not:
            return None
        raw = self.kernel.read_present(self.base + frame * self.size,
                                       self.size)
        if raw is None:
            return None
        pte_va, = struct.unpack_from("<Q", raw, self.pte_at)
        try:
            pa, _, _ = paging.translate(pte_va)
        except Unavailable:
            return None
        if isinstance(pa, tuple) or pa != entry_pa:
            return None
        return struct.unpack_from("<Q", raw, self.orig_at)[0]


def attach_layout(phys, ident, layout):
    """Everything about reading this image that needs the kernel's exact
    layout, for every address space over it: the invalid-entry mask, the
    entries a hibernation file's kernel converted, and the page frame
    database (used with page files, for standby pages a hibernation file
    leaves out)."""
    attach_invalid_mask(phys, layout, invalid_pte_mask(phys, ident, layout))
    attach_hiber_converted(phys, layout)
    try:
        attach_pfn(phys, PfnDatabase(phys, ident, layout))
    except (Unavailable, ValueError, KeyError, struct.error):
        attach_pfn(phys, None)


def attach_hiber_converted(phys, layout):
    """In a hibernation file, the kernel's hibernation code has turned
    valid kernel entries into entries that are not valid but keep their
    frame, marked by _MMPTE_PROTOTYPE.HiberVerifyConverted (with Prototype
    set), from the exact build's symbols. Let every address space over
    this image read such an entry as the valid one it was. Only for an
    image that is a hibernation file (engine/hiberfile.py)."""
    f = (layout or {}).get("types", {}).get("_MMPTE_PROTOTYPE", {}) \
        .get("fields", {})
    conv = f.get("HiberVerifyConverted", {}).get("bits")
    proto = f.get("Prototype", {}).get("bits")
    phys.strata_hiber_converted = (1 << conv[0]) | (1 << proto[0]) \
        if conv and proto and getattr(phys, "header_builds", None) \
        else None


def attach_pfn(phys, pfn):
    """Let every address space over this image find the page file copy of
    standby pages the image left out (a PfnDatabase, or None)."""
    phys.strata_pfn = pfn if pfn is not None and not pfn.why_not else None


def software_pte_reason(entry, mode, unswizzle=None):
    """Why a Windows page table entry that is not valid holds no page.
    `unswizzle` is (SwizzleBit, invalid-entry mask) for builds that set
    the mask in such entries (see PageFiles)."""
    if unswizzle and not entry & unswizzle[0]:
        entry &= ~unswizzle[1]
    if entry == 0:
        return "not mapped"
    if mode == ARM64:
        return ("not valid (Windows' ARM64 entries for pages not in memory "
                "are not read)")
    if entry & PROTO:
        return "prototype PTE (shared section; not resolved yet)"
    high = entry >> 32 if mode != X86 else entry >> 12
    if mode != X86 and high == 0xFFFFFFFF:
        return ("not in memory (no page file location: Windows looks this "
                "page up in its region description when it is touched)")
    if unswizzle and high == 1:
        return ("not in memory (page file page 1, which Windows uses as a "
                "marker, not as a location)")
    if high:
        return "in the page file"
    return "not resident (demand zero or not yet committed)"


# Windows writes a page table to the page file only when none of its
# entries names a page in memory (valid or transition), so a table read
# from the page file that has one is not that table any more: the page
# file was taken later (as from a disk imaged after the memory) and the
# slot has been reused. Nothing under it is read.
STALE_PAGEFILE_TABLE = ("its page table was in the page file, but what the "
                        "page file holds there now is not that table (it "
                        "names a page in memory); the page file is from "
                        "later than this memory")


def attach_pagefiles(phys, pagefiles):
    """Read pages that went to the page file from these (a PageFiles, or
    None to stop) for every address space over this memory image."""
    phys.strata_pagefiles = pagefiles


def _reused(table):
    """Whether a page that should be a page table (x64 or PAE) holds
    something else, given to it while the memory was captured. In entries for pages in memory
    bits 48 to 51 are the top of an address no machine has that much memory
    for: zero, or on some the same mark on all."""
    if not any(table[6::8].translate(LOW_BITS)):
        return False
    return len({high & 15 for low, high in zip(table[::8], table[6::8])
                if low & VALID}) > 2


class Paging:
    """Translation for one address space: a mode and a directory table base
    (the CR3 value) over a physical memory image (engine/memimage.py)."""

    def __init__(self, phys, dtb, mode, pagefiles=None, pfn=True):
        self.phys = phys
        self.mode = mode
        self.dtb = dtb
        # PageFiles: where to read a page whose entry says it went to the
        # page file. Without it such pages are reported as not resident.
        # The examiner's page files are attached to the memory image
        # itself (attach_pagefiles), so every reader of it uses them.
        if pagefiles is None:
            pagefiles = getattr(phys, "strata_pagefiles", None)
        self.pagefiles = pagefiles if pagefiles and \
            not pagefiles.why_not and mode != ARM64 else None
        # The compressed store (engine/memstore.py), attached to the image
        # once its processes are known: pages whose entries name it are
        # read from it, as state "compressed".
        store = getattr(phys, "strata_store", None)
        self.store = store if store is not None and mode != ARM64 else None
        # The page frame database (PfnDatabase): for entries in transition
        # whose frame the image does not hold, used with the page files.
        self.pfn = getattr(phys, "strata_pfn", None) \
            if pfn and self.pagefiles is not None else None
        self._plain = None
        conv = getattr(phys, "strata_hiber_converted", None)
        self.converted = conv if conv and mode == X64 else None
        self._tables = OrderedDict()
        # Entries naming a page in memory found in page tables read from
        # the page file (see STALE_PAGEFILE_TABLE), counted by walk().
        self.stale_pagefile_entries = 0
        # Page tables that hold something else now (_reused): not followed.
        self.reused_tables = set()
        if mode == X64:
            self.width, self.fmt = 8, "<Q"
            # (shift, index bits, large page allowed)
            self.levels = ((39, 9, False), (30, 9, True), (21, 9, True),
                           (12, 9, False))
            self.valid_mask = 0x000FFFFFFFFFF000
            # A Windows entry that is not valid carries extra high bits
            # in its frame number on processors that need the L1 Terminal
            # Fault mitigation (they point the entry at memory that cannot
            # exist). The frame is the bits below 45, the 32 TiB a
            # Windows machine can address.
            self.trans_mask = 0x00001FFFFFFFF000
            self.top = dtb & 0x000FFFFFFFFFF000
        elif mode == PAE:
            self.width, self.fmt = 8, "<Q"
            self.levels = ((30, 2, False), (21, 9, True), (12, 9, False))
            self.valid_mask = 0x000FFFFFFFFFF000
            self.trans_mask = 0x0000003FFFFFF000
            self.top = dtb & 0xFFFFFFE0
        elif mode == X86:
            self.width, self.fmt = 4, "<I"
            self.levels = ((22, 10, True), (12, 10, False))
            self.valid_mask = 0xFFFFF000
            self.trans_mask = 0xFFFFF000
            self.top = dtb & 0xFFFFF000
        elif mode == ARM64:
            self.width, self.fmt = 8, "<Q"
            self.levels = ((39, 9, False), (30, 9, True), (21, 9, True),
                           (12, 9, False))
            self.valid_mask = 0x0000FFFFFFFFF000
            self.trans_mask = None
            self.top = dtb & 0x0000FFFFFFFFF000
        else:
            raise ValueError(mode)
        self.va_bits = 48 if mode in (X64, ARM64) else 32

    # --- table reads ----------------------------------------------------------

    def _table(self, base, depth=1):
        if isinstance(base, tuple):             # a table in the page file
            t = self._tables.get(base)
            if t is None:
                t = self.pagefiles.read(base[1], base[2], PAGE)
                if t is not None:
                    self._tables[base] = t
            return t
        # PAE's top table is 32 bytes. The same address can also be named as
        # an ordinary table further down, which is a whole page.
        top = self.mode == PAE and depth == 0
        key = ("top", base) if top else base
        if base in self.reused_tables:
            return None
        t = self._tables.get(key)
        if t is None:
            size = 32 if top else PAGE
            present = self.phys.present(base, size)
            if sum(n for _, n in present) != size:
                return None
            t = self.phys.read_at(base, size)
            if self.mode in (X64, PAE) and depth and _reused(t):
                self.reused_tables.add(base)
                return None
            self._tables[key] = t
            if len(self._tables) > 4096:
                self._tables.popitem(last=False)
        else:
            self._tables.move_to_end(key)
        return t

    def _next(self, entry, depth=None):
        """(physical address of what the entry points at, state) or None.
        `depth` is the level the entry was read at (needed on ARM64, where
        a valid descriptor without bit 1 is a block at levels 1 and 2 and
        invalid at levels 0 and 3)."""
        if self.mode == ARM64:
            if not entry & VALID:
                return None
            if not entry & ARM_TABLE and (
                    depth is None or depth in (0, len(self.levels) - 1)):
                return None
            return entry & self.valid_mask, "valid"
        if entry & VALID:
            return entry & self.valid_mask, "valid"
        if self.converted and entry & self.converted == self.converted:
            # Valid before the machine hibernated (attach_hiber_converted).
            return entry & self.valid_mask, "valid"
        if entry & TRANS and not entry & PROTO:
            return entry & self.trans_mask, "transition"
        return None

    def _standby_copy(self, base, index, nxt):
        """("standby", number, offset, frame) for the page file copy of a
        page in transition whose frame the image does not hold, or None.
        `base` is the table the entry was read from: a frame, or a
        ("standby", ...) table, whose entries are those of its frame."""
        if self.pfn is None or nxt[1] != "transition" or \
                sum(n for _, n in self.phys.present(nxt[0], PAGE)) == PAGE:
            return None
        if isinstance(base, tuple):
            if base[0] != "standby":
                return None
            base = base[3]
        if self._plain is None:
            self._plain = Paging(self.phys, self.dtb, self.mode, pfn=False)
        orig = self.pfn.original(nxt[0] >> 12, base + index * self.width,
                                 self._plain)
        if orig is None or orig & (VALID | TRANS | PROTO):
            return None
        where = self.pagefiles.locate(orig)
        if where is None or self.pagefiles.files.get(where[0]) is None:
            return None
        return ("standby", where[0], where[1], nxt[0])

    @staticmethod
    def _stale(base, nxt):
        """True for an entry naming a page in memory in a table read from
        the page file (STALE_PAGEFILE_TABLE). A table on the standby list
        (read from its page file copy through the page frame database) is
        the table as it is, but no valid entry is left in a table that
        leaves the working set."""
        return nxt is not None and isinstance(base, tuple) and (
            base[0] != "standby" or nxt[1] == "valid")

    def _large(self, entry, depth):
        """True if this valid entry maps a large page (block) itself."""
        shift, bits, large_ok = self.levels[depth]
        if not large_ok or not (entry & VALID or self.converted and
                                entry & self.converted == self.converted):
            return False
        if self.mode == ARM64:
            return not entry & ARM_TABLE
        return bool(entry & PS)

    def page_of(self, entry):
        """The physical page a page table entry (or a prototype entry,
        which has the same form) names while its data is in memory: valid,
        or in transition. None otherwise."""
        nxt = self._next(entry, len(self.levels) - 1)
        return nxt[0] if nxt else None

    def canonical(self, va):
        if self.mode in (X64, ARM64) and va & (1 << 47):
            return va | 0xFFFF000000000000
        return va

    def in_kernel(self, va):
        """Whether an address is outside what Windows gives a process."""
        return va >= 1 << (47 if self.mode in (X64, ARM64) else 31)

    # --- translation ----------------------------------------------------------

    def translate(self, va):
        """(physical address, page size, "valid" or "transition") for `va`,
        or Unavailable with the reason."""
        va &= (1 << self.va_bits) - 1
        base = self.top
        state = "valid"
        for depth, (shift, bits, large_ok) in enumerate(self.levels):
            table = self._table(base, depth)
            if table is None:
                raise Unavailable(self.canonical(va),
                                  "page table at physical 0x%X %s" % (
                                      base, "holds other data now"
                                      if base in self.reused_tables else
                                      "was not captured"))
            index = (va >> shift) & ((1 << bits) - 1)
            entry = struct.unpack_from(self.fmt, table,
                                       index * self.width)[0]
            nxt = self._next(entry, depth)
            last = depth == len(self.levels) - 1
            if self._stale(base, nxt):
                raise Unavailable(self.canonical(va), STALE_PAGEFILE_TABLE,
                                  entry)
            if nxt is None and last and self.store is not None and \
                    (not isinstance(base, tuple) or base[0] == "standby"):
                key = self.store.owns(entry)
                if key is not None:
                    return ("store", key, va & 0xFFF), PAGE, "compressed"
            if nxt is None:
                # PAE's four top entries are always present; any other
                # entry can name a page (or page table) in the page file.
                where = self.pagefiles.locate(entry) \
                    if self.pagefiles and (depth or self.mode != PAE) \
                    else None
                if where is not None and \
                        self.pagefiles.files.get(where[0]) is not None:
                    if last:
                        return ("pagefile", where[0], where[1] |
                                (va & 0xFFF)), PAGE, "pagefile"
                    base = ("pagefile", where[0], where[1])
                    continue
                raise Unavailable(self.canonical(va), self._why(entry),
                                  entry)
            copy = self._standby_copy(base, index, nxt)
            if copy is not None:
                if last:
                    return ("pagefile", copy[1], copy[2] | (va & 0xFFF)), \
                        PAGE, "pagefile"
                base = copy
                continue
            if nxt[1] == "transition":
                state = "transition"
            if not last and self._large(entry, depth):
                size = 1 << shift
                frame = entry & self.valid_mask & ~(size - 1)
                if self.mode == X86:
                    frame &= 0xFFC00000
                return frame | (va & (size - 1)), size, state
            if last:
                return nxt[0] | (va & 0xFFF), PAGE, state
            base = nxt[0]
        raise AssertionError("unreachable")

    def _why(self, entry):
        """Why the page an entry that is not valid stands for is not
        there."""
        return software_pte_reason(
            entry, self.mode, getattr(self.phys, "strata_unswizzle", None))

    def leaf_entry(self, va):
        """The last paging entry for `va` (a page table entry, or a large
        page's directory entry) as stored, valid or not; None if a table
        on the way is not valid or not captured."""
        va &= (1 << self.va_bits) - 1
        base = self.top
        for depth, (shift, bits, large_ok) in enumerate(self.levels):
            table = self._table(base, depth)
            if table is None:
                return None
            index = (va >> shift) & ((1 << bits) - 1)
            entry = struct.unpack_from(self.fmt, table,
                                       index * self.width)[0]
            last = depth == len(self.levels) - 1
            if last or self._large(entry, depth):
                return entry
            if self._next(entry, depth) is None or not entry & VALID:
                return None
            base = entry & self.valid_mask
        return None

    def dirty(self, va):
        """True if the page holding `va` is valid and its entry's dirty bit
        is set (the page was written since it was mapped), False if valid
        and clean, None if it is not valid. Only a valid entry's bit 6
        means dirty: in an entry that is not valid Windows keeps the
        page's protection there."""
        if self.mode == ARM64:
            # ARM64 records writes through access permission and dirty
            # bit modifier bits that Windows manages itself; not read.
            return None
        entry = self.leaf_entry(va)
        if entry is None or not entry & VALID:
            return None
        return bool(entry & DIRTY)

    def read(self, va, length):
        """Bytes at `va`, with zeros where a page does not resolve, and the
        list of (va, length) that did not."""
        out = bytearray(length)
        missing = []
        pos = 0
        while pos < length:
            at = va + pos
            take = min(PAGE - (at & 0xFFF), length - pos)
            try:
                pa, _, _ = self.translate(at)
                if isinstance(pa, tuple) and pa[0] == "store":
                    page = self.store.page(pa[1])
                    if page is None:
                        missing.append((at, take))
                    else:
                        out[pos:pos + take] = page[pa[2]:pa[2] + take]
                elif isinstance(pa, tuple):        # from the page file
                    got = self.pagefiles.read(pa[1], pa[2], take)
                    if got is None:
                        missing.append((at, take))
                    else:
                        out[pos:pos + take] = got
                else:
                    got = self.phys.read_at(pa, take)
                    out[pos:pos + len(got)] = got
                    if self.phys.present(pa, take) != [(pa, take)]:
                        missing.append((at, take))
            except Unavailable:
                missing.append((at, take))
            pos += take
        return bytes(out), missing

    def read_present(self, va, length):
        """Bytes at `va`, or None when any of them does not resolve."""
        data, missing = self.read(va, length)
        return None if missing else data

    def walk(self, lo=0, hi=None):
        """Every resolving range in [lo, hi), in address order, as
        (virtual address, physical address, length, state); adjacent pages
        that are adjacent in both spaces and share a state are joined.
        With page files attached, pages in them come as state "pagefile"
        with ("pagefile", file number, offset) for the physical address.
        With the compressed store attached, pages in it come one by one as
        state "compressed" with ("store", key, 0); whether each can be read
        is known only when it is."""
        hi = (1 << self.va_bits) if hi is None else min(hi, 1 << self.va_bits)
        lo &= (1 << self.va_bits) - 1
        if hi <= lo:
            return
        run = None
        for va, pa, size, state in self._walk(self.top, 0, 0, lo, hi,
                                              "valid", set()):
            if run and run[0] + run[2] == va and run[3] == state and (
                    run[1] + run[2] == pa if not isinstance(pa, tuple) else
                    run[1][:2] == pa[:2] and run[1][2] + run[2] == pa[2]):
                run[2] += size
                continue
            if run:
                yield (self.canonical(run[0]), run[1], run[2], run[3])
            run = [va, pa, size, state]
        if run:
            yield (self.canonical(run[0]), run[1], run[2], run[3])

    def _walk_below(self, base, depth, prefix, lo, hi, state, empty):
        """_walk of the table under one entry. A table that maps nothing is
        remembered and not walked again: in damaged or altered memory a few
        tables can point at each other, which at four levels is billions of
        visits that yield nothing."""
        if (base, depth) in empty:
            return
        stale, found = self.stale_pagefile_entries, False
        for r in self._walk(base, depth, prefix, lo, hi, state, empty):
            found = True
            yield r
        if not found and stale == self.stale_pagefile_entries and \
                lo <= prefix and \
                prefix + (1 << self.levels[depth - 1][0]) <= hi:
            empty.add((base, depth))

    def _walk(self, base, depth, prefix, lo, hi, state, empty):
        shift, bits, large_ok = self.levels[depth]
        table = self._table(base, depth)
        if table is None:
            return
        span = 1 << shift
        first = max(0, (lo - prefix) >> shift) if lo > prefix else 0
        last = min((1 << bits) - 1, (hi - 1 - prefix) >> shift)
        if last < first:
            return
        count = len(table) // self.width
        entries = struct.unpack("<%d%s" % (count, self.fmt[1]), table)
        for index in range(first, last + 1):
            entry = entries[index]
            if not entry:
                continue
            nxt = self._next(entry, depth)
            va = prefix + (index << shift)
            if self._stale(base, nxt):
                self.stale_pagefile_entries += 1
                continue
            if nxt is None and self.store is not None and \
                    depth == len(self.levels) - 1 and \
                    (not isinstance(base, tuple) or base[0] == "standby"):
                key = self.store.owns(entry)
                if key is not None:
                    if lo <= va < hi:
                        yield va, ("store", key, 0), span, "compressed"
                    continue
            if nxt is None:
                where = self.pagefiles.locate(entry) \
                    if self.pagefiles and (depth or self.mode != PAE) \
                    else None
                if where is None or \
                        self.pagefiles.files.get(where[0]) is None:
                    continue
                where = ("pagefile", where[0], where[1])
                if depth == len(self.levels) - 1:
                    if lo <= va < hi:
                        yield va, where, span, "pagefile"
                    continue
                for r in self._walk_below(where, depth + 1, va, lo, hi,
                                          state, empty):
                    yield r
                continue
            final = depth == len(self.levels) - 1
            copy = self._standby_copy(base, index, nxt)
            if copy is not None:
                if final:
                    if lo <= va < hi:
                        yield va, ("pagefile", copy[1], copy[2]), span, \
                            "pagefile"
                    continue
                for r in self._walk_below(copy, depth + 1, va, lo, hi,
                                          state, empty):
                    yield r
                continue
            st = "transition" if nxt[1] == "transition" else state
            if not final and self._large(entry, depth):
                frame = entry & self.valid_mask & ~(span - 1)
                if self.mode == X86:
                    frame &= 0xFFC00000
                a, b = max(va, lo), min(va + span, hi)
                yield a, frame + (a - va), b - a, st
            elif final:
                yield va, nxt[0], span, st
            else:
                for r in self._walk_below(nxt[0], depth + 1, va, lo, hi, st,
                                          empty):
                    yield r


    def find_va(self, targets, lo=0, hi=None, limit=64):
        """Virtual addresses in [lo, hi) whose page maps to one of the
        physical pages in `targets`: [(va, physical page)]. Leaf tables are
        searched for the target's frame bytes, not decoded entry by entry,
        so a whole kernel address space is covered in seconds."""
        hi = (1 << self.va_bits) if hi is None else min(hi, 1 << self.va_bits)
        lo &= (1 << self.va_bits) - 1
        targets = sorted(set(t & ~0xFFF for t in targets))
        out = []
        self._find(self.top, 0, 0, lo, hi, targets, out, limit, set())
        return [(self.canonical(va), pa) for va, pa in out]

    def _find(self, base, depth, prefix, lo, hi, targets, out, limit,
              without):
        """`without`: tables already searched whole that hold none of the
        targets, so tables that point at each other are searched once."""
        shift, bits, large_ok = self.levels[depth]
        table = self._table(base, depth)
        if table is None or len(out) >= limit:
            return
        final = depth == len(self.levels) - 1
        first = max(0, (lo - prefix) >> shift) if lo > prefix else 0
        last = min((1 << bits) - 1, (hi - 1 - prefix) >> shift)
        if final:
            for t in targets:
                needle = struct.pack(self.fmt, t)
                needle = needle[2:6] if self.width == 8 else needle[2:4]
                at = table.find(needle)
                while at >= 0:
                    index = (at - 2) // self.width
                    if (at - 2) % self.width == 0 and first <= index <= last:
                        e = struct.unpack_from(self.fmt, table,
                                               index * self.width)[0]
                        nxt = self._next(e, depth)
                        if nxt and nxt[0] == t:
                            out.append((prefix + (index << shift), t))
                    at = table.find(needle, at + 1)
            return
        count = len(table) // self.width
        entries = struct.unpack("<%d%s" % (count, self.fmt[1]), table)
        span = 1 << shift
        for index in range(first, last + 1):
            entry = entries[index]
            if not entry:
                continue
            nxt = self._next(entry, depth)
            if nxt is None and not self._large(entry, depth):
                continue
            va = prefix + (index << shift)
            if self._large(entry, depth):
                frame = entry & self.valid_mask & ~(span - 1)
                if self.mode == X86:
                    frame &= 0xFFC00000
                for t in targets:
                    if frame <= t < frame + span:
                        out.append((va + (t - frame), t))
                continue
            if (nxt[0], depth + 1) in without:
                continue
            before = len(out)
            self._find(nxt[0], depth + 1, va, lo, hi, targets, out, limit,
                       without)
            if len(out) >= limit:
                return
            if len(out) == before and lo <= va and va + span <= hi:
                without.add((nxt[0], depth + 1))


# --- finding the directory table base ---------------------------------------------

def _self_ref(page, pa, width, indexes, arm=False):
    """The one index in `indexes` whose valid entry points at `pa` itself,
    or None (none, or more than one anywhere in the page). With `arm` the
    entry must be an ARM64 table descriptor."""
    fmt = "<Q" if width == 8 else "<I"
    mask = 0x000FFFFFFFFFF000 if width == 8 else 0xFFFFF000
    # Bits 16-47 (16-31 for 32-bit entries) of the entry are the address
    # alone: no flag or no-execute bit can differ there, so a page without
    # them is ruled out by one search.
    needle = struct.pack(fmt, pa)[2:6] if width == 8 else \
        struct.pack(fmt, pa)[2:4]
    if needle not in page or len(page) < PAGE:
        return None
    hits = []
    for i in range(PAGE // width):
        e = struct.unpack_from(fmt, page, i * width)[0]
        if e & VALID and (e & mask) == pa and \
                (not arm or e & ARM_TABLE):
            hits.append(i)
    if len(hits) == 1 and hits[0] in indexes:
        return hits[0]
    return None


def is_self_referencing(phys, dtb, mode):
    """True when `dtb` holds the self-referencing entry Windows keeps in its
    top-level table (in the fourth page directory, for PAE)."""
    if mode in (X64, ARM64):
        top = dtb & 0x000FFFFFFFFFF000
        page = phys.read_at(top, PAGE)
        return _self_ref(page, top, 8, X64_SELF_RANGE,
                         arm=mode == ARM64) is not None
    if mode == X86:
        top = dtb & 0xFFFFF000
        page = phys.read_at(top, PAGE)
        return _self_ref(page, top, 4, (0x300,)) is not None
    pdpt = phys.read_at(dtb & 0xFFFFFFE0, 32)
    if len(pdpt) < 32:
        return False
    pd3 = struct.unpack_from("<Q", pdpt, 24)[0]
    if not pd3 & VALID:
        return False
    pd3 &= 0x000FFFFFFFFFF000
    page = phys.read_at(pd3, PAGE)
    return _self_ref(page, pd3, 8, (3,)) is not None


# Where a raw image's first Windows page table is looked for, and the address
# at which a PC puts the memory that its devices' addresses displace.
_LOW = 64 << 20
_FOUR_GIB = 1 << 32
_ADDRESS = 0x000FFFFFFFFFF000


class _Low:
    """The start of a memory image, for find_dtbs()."""

    def __init__(self, phys, size):
        self._phys, self._size = phys, min(size, _LOW)

    def runs_present(self):
        return [(0, self._size)]

    def read_at(self, offset, length):
        return self._phys.read_at(offset, length)


def _kernel_tables(phys, dtb, size):
    """(the kernel half of a four-level top table, True when it or a table
    below it leads to a table at or past `size`)."""
    top = struct.unpack("<512Q", phys.read_at(dtb, PAGE))
    seen, todo, beyond = {dtb}, [(dtb, 0)], False
    while todo:
        at, level = todo.pop()
        page = phys.read_at(at, PAGE)
        if len(page) < PAGE:
            continue
        entries = struct.unpack("<512Q", page)
        for e in entries[256:] if not level else entries:
            to = e & _ADDRESS
            if not e & VALID or e & PS or to in seen:
                continue
            if to >= size:
                beyond = True
            elif level < 1:
                seen.add(to)
                todo.append((to, level + 1))
    return top, beyond


def raw_gap(phys, size):
    """What a raw image of a 64-bit Windows PC says about addresses its
    capture tool left out: None (nothing points past the end of the file),
    or (address, length) of the one range before 4 GiB that is missing, or
    (None, 0) when there is something past the end but not such a range.

    A PC with 4 GiB or more has devices below 4 GiB and the memory they
    displace above it. Most tools write that range as zeros; some leave it
    out, and then file offset is not physical address after it. Every
    process's top-level page table holds its own address, so where those
    tables are in the file tells the one from the other."""
    found = next(((d, m) for d, m in find_dtbs(_Low(phys, size))
                  if m == X64), None)
    if found is None:
        return None
    top, beyond = _kernel_tables(phys, found[0], size)
    if not beyond:
        return None
    own = next(i for i in X64_SELF_RANGE
               if top[i] & VALID and top[i] & _ADDRESS == found[0])
    shared = [i for i in range(256, 512) if i != own and top[i] & VALID]
    moved = []                          # (file offset, address - offset)
    for start in range(0, size, 1 << 22):
        data = phys.read_at(start, min(1 << 22, size - start))
        data = memoryview(data)[:len(data) - len(data) % PAGE].cast("Q")
        for n, e in enumerate(data[own::512]):
            to = e & _ADDRESS
            here = start + n * PAGE
            if not e & VALID or to < here:
                continue
            page = data[n * 512:n * 512 + 512]
            # The kernel half is the same in every process, but for the
            # session's own entry and what was added since.
            same = sum((page[i] ^ top[i]) & _ADDRESS == 0 for i in shared)
            if shared and same * 4 >= len(shared) * 3:
                moved.append((here, to - here))
    shifts = {d for _, d in moved if d}
    if len(shifts) != 1:
        return None, 0
    shift = shifts.pop()
    gap = _FOUR_GIB - shift
    if not 1 << 20 <= gap < size or \
            any((at >= gap) != bool(d) for at, d in moved):
        return None, 0
    return gap, shift


def find_dtbs(phys, limit=64):
    """Candidate (dtb, mode) pairs, found by scanning physical memory for a
    self-referencing top-level table, in address order and as they are
    asked for. Each is only a candidate until a kernel is found through it:
    tables of processes that have exited, partly reused, look the same."""
    count = 0
    for start, length in phys.runs_present():
        pa = start + (-start % PAGE)
        while pa + PAGE <= start + length:
            chunk_len = min(1 << 22, start + length - pa)
            chunk_len -= chunk_len % PAGE
            data = phys.read_at(pa, chunk_len)
            for off in range(0, len(data), PAGE):
                page = data[off:off + PAGE]
                here = pa + off
                if here == 0:
                    continue
                for mode, width, indexes in (
                        (X64, 8, X64_SELF_RANGE), (X86, 4, (0x300,)),
                        (PAE, 8, (3,))):
                    if _self_ref(page, here, width, indexes) is None:
                        continue
                    found = []
                    if mode == X64:
                        entries = struct.unpack("<512Q", page)
                        # A valid entry with bit 7 set is reserved in a
                        # PML4; a real one has none.
                        if not any(e & VALID and e & PS for e in entries):
                            found.append((here, X64))
                        # The same table could be ARM64's level 0, where
                        # every valid descriptor is a table (bit 1 set).
                        # Which one it is, the kernel found through it says
                        # (KERNEL_MACHINE).
                        if all(e & ARM_TABLE for e in entries if e & VALID):
                            found.append((here, ARM64))
                    elif mode == X86:
                        found.append((here, X86))
                    else:
                        top = here - 4 * PAGE
                        if top >= 0:
                            pdpt = phys.read_at(top, 32)
                            want = [top + (i + 1) * PAGE for i in range(4)]
                            got = [e & 0x000FFFFFFFFFF000 for e in
                                   struct.unpack("<4Q", pdpt)]
                            if got == want:
                                found.append((top, PAE))
                    for candidate in found:
                        yield candidate
                    count += len(found)
                    if count >= limit:
                        return
            pa += chunk_len


# --- identifying the kernel -----------------------------------------------------

RSDS = re.compile(rb"RSDS(.{16})(.{4})((?i:nt[a-z]{4,6}\.pdb))\x00",
                  re.DOTALL)


def guid_text(raw):
    d1, d2, d3 = struct.unpack_from("<IHH", raw)
    return "%08X%04X%04X%s" % (d1, d2, d3, raw[8:].hex().upper())


def scan_codeview(phys):
    """Physical addresses of kernel CodeView records: [(pa, name, guid,
    age)]. Records that straddle a page boundary are found too, since
    whole runs are scanned with an overlap."""
    out = []
    seen = set()
    for start, length in phys.runs_present():
        pos = start
        while pos < start + length:
            n = min(1 << 24, start + length - pos)
            data = phys.read_at(pos, n + 64)
            for m in RSDS.finditer(data):
                if m.start() >= n:
                    continue
                name = m.group(3).lower()
                if name not in KERNEL_PDBS:
                    continue
                pa = pos + m.start()
                if pa in seen:
                    continue
                seen.add(pa)
                out.append((pa, name.decode(), guid_text(m.group(1)),
                            struct.unpack("<I", m.group(2))[0]))
            pos += n
    return out


def parse_pe(read, base):
    """Header facts of the PE image mapped at `base`, read through `read`
    (va, n) -> bytes or None; None when it is not a PE image."""
    head = read(base, PAGE)
    if not head or head[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew > PAGE - 0x108 or head[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return None
    machine, sections, stamp = struct.unpack_from("<HHI", head, e_lfanew + 4)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic == 0x20B:
        size_of_image = struct.unpack_from("<I", head, opt + 56)[0]
        dirs = opt + 112
    elif magic == 0x10B:
        size_of_image = struct.unpack_from("<I", head, opt + 56)[0]
        dirs = opt + 96
    else:
        return None
    if dirs + 7 * 8 > len(head):
        return None
    debug_rva, debug_size = struct.unpack_from("<II", head, dirs + 6 * 8)
    return {"machine": machine, "timestamp": stamp,
            "size_of_image": size_of_image, "debug_rva": debug_rva,
            "debug_size": debug_size, "pe32plus": magic == 0x20B}


def codeview_of(read, base, pe):
    """Virtual address of the CodeView record the PE's debug directory
    names, or None."""
    if not pe["debug_rva"] or pe["debug_size"] < 28 or \
            pe["debug_size"] > 28 * 32:
        return None
    raw = read(base + pe["debug_rva"], pe["debug_size"])
    if raw is None:
        return None
    for i in range(0, len(raw) - 27, 28):
        kind, size, rva = struct.unpack_from("<I I I", raw, i + 12)
        if kind == 2 and size >= 24:
            return base + rva
    return None


def kernel_range(mode):
    if mode in (X64, ARM64):
        return 0xFFFF800000000000, 0x10000000000000000
    return 0x80000000, 0x100000000


def identify_kernel(phys, paging, records=None, back_limit=64 << 20):
    """Kernels whose CodeView record is reached through `paging` from a PE
    image that names it: [{base, pdb, guid, age, ...}]."""
    records = scan_codeview(phys) if records is None else records
    if not records:
        return []
    wanted = {r[0] & ~0xFFF: r for r in records}
    lo, hi = kernel_range(paging.mode)
    hits = [(va, wanted[page]) for va, page in
            paging.find_va(list(wanted), lo, hi)]
    read = paging.read_present
    kernels = []
    seen = set()
    for page_va, (rec_pa, name, guid, age) in hits:
        rec_va = page_va + (rec_pa & 0xFFF)
        base = page_va
        stop = max(0, page_va - back_limit)
        while base >= stop:
            pe = parse_pe(read, base)
            if pe and pe["size_of_image"] and \
                    base <= rec_va < base + pe["size_of_image"]:
                if codeview_of(read, base, pe) == rec_va and \
                        pe["machine"] == KERNEL_MACHINE.get(paging.mode):
                    key = (base, guid, age)
                    if key not in seen:
                        seen.add(key)
                        kernels.append({
                            "base": paging.canonical(base), "pdb": name,
                            "guid": guid, "age": age,
                            "symbol_key": "%s/%s%X" % (name, guid, age),
                            "timestamp": pe["timestamp"],
                            "size_of_image": pe["size_of_image"],
                            "machine": pe["machine"]})
                break
            base -= PAGE
    return kernels


def kuser_version(paging):
    """(major, minor, build or None) from KUSER_SHARED_DATA, or None."""
    data = paging.read_present(KUSER[paging.mode], 0x280)
    if data is None:
        return None
    build_raw, = struct.unpack_from("<I", data, 0x260)
    major, minor = struct.unpack_from("<II", data, 0x26C)
    if not (4 <= major <= 10 and minor <= 3):
        return None
    # NtBuildNumber (Windows 10 and later): the build, with 0xF or 0xC in
    # the top nibble on some releases for a free or checked build.
    build = build_raw & 0xFFFF if major >= 10 and \
        build_raw & 0x0FFF0000 == 0 and build_raw & 0xFFFF else None
    return major, minor, build


LINUX_BANNER = re.compile(rb"Linux version [0-9][^\x00\n]{10,400}")


def linux_banners(phys, limit=16):
    out = OrderedDict()
    for start, length in phys.runs_present():
        pos = start
        while pos < start + length:
            n = min(1 << 24, start + length - pos)
            data = phys.read_at(pos, n + 512)
            for m in LINUX_BANNER.finditer(data):
                if m.start() < n:
                    b = m.group(0).decode("ascii", "replace")
                    out[b] = out.get(b, 0) + 1
            pos += n
    return sorted(out.items(), key=lambda kv: -kv[1])[:limit]


# --- putting it together ------------------------------------------------------------

def _identify_linux(phys, out):
    """Fill `out` in for the one Linux kernel the image holds, if there is
    one (engine/linuxmem.py)."""
    from . import linuxmem
    kernel = linuxmem.attach(phys)
    if kernel is None:
        return False
    kernel.load()
    out.update(
        os="Linux", linux_banners=[b for b, _ in linux_banners(phys)],
        mode=X64, mode_text="x64 five-level paging" if kernel.paging.five
        else MODES[X64], dtb="0x%X" % kernel.paging.dtb,
        dtb_source="the kernel's crash dump record",
        linux={"release": kernel.release, "build_id": kernel.build_id,
               "symbols": kernel.symbols.count if kernel.symbols else None,
               "types": len(kernel.types) if kernel.types else None})
    if kernel.why_not:
        out["findings"].append(kernel.why_not)
    return True


def _header_mode(details):
    if details.get("bits") == 64:
        return {"x64": X64, "ARM64": ARM64}.get(details.get("machine"))
    if details.get("bits") == 32:
        return PAE if details.get("pae") else X86
    return None


def identify(phys):
    """What the image itself says about the machine, for a memory image
    from engine/memimage.py: {"os", "mode", "dtb", "dtb_source", "kernel",
    "windows_version", "findings", ...}. Nothing here comes from what the
    examiner was told; the dump header's claims are checked, not trusted."""
    d = getattr(phys, "details", {}) or {}
    out = {"os": None, "findings": []}
    records = scan_codeview(phys)
    headers = []
    header_dtb = d.get("directory_table_base")
    if header_dtb:
        mode = _header_mode(d)
        dtb = int(header_dtb, 16)
        if mode and is_self_referencing(phys, dtb, mode):
            headers.append((dtb, mode, "dump header"))
        else:
            out["findings"].append(
                "The dump header's page table base (%s) is not a "
                "self-referencing %s table in this image; it was not used."
                % (header_dtb, MODES.get(mode, "page")))

    def candidates():
        for c in headers:
            yield c
        if records:
            for dtb, mode in find_dtbs(phys):
                if (dtb, mode) not in [c[:2] for c in headers]:
                    yield dtb, mode, "found by scan"

    for dtb, mode, source in candidates():
        paging = Paging(phys, dtb, mode)
        kernels = identify_kernel(phys, paging, records)
        if not kernels:
            continue
        out.update(os="Windows", mode=mode, mode_text=MODES[mode],
                   dtb="0x%X" % dtb, dtb_source=source, kernels=kernels,
                   kernel=kernels[0])
        if len({k["symbol_key"] for k in kernels}) > 1:
            out["findings"].append(
                "More than one kernel image is mapped (%s); each is "
                "listed, and none is chosen for analysis."
                % ", ".join(sorted({k["symbol_key"] for k in kernels})))
            out["kernel"] = None
        builds = getattr(phys, "header_builds", None)
        if builds is not None and out["kernel"] and \
                out["kernel"]["symbol_key"] not in builds:
            # A hibernation file's header was read with the offsets of the
            # builds in `builds`; another build's kernel wrote it.
            out["findings"].append(
                "The container's header was read with the layout of "
                "kernel build %s, but the kernel in this memory is %s, so "
                "the header was read with another build's offsets and "
                "nothing in this image is analysed." % (
                    ", ".join(builds), out["kernel"]["symbol_key"]))
            out["kernel"] = None
        v = kuser_version(paging)
        if v:
            out["windows_version"] = "%d.%d%s (shared data page)" % (
                v[0], v[1], " build %d" % v[2] if v[2] else "")
            if v[2] and d.get("windows_build") and \
                    v[2] // 1000 != d["windows_build"] // 1000:
                out["findings"].append(
                    "The dump header records build %d but the kernel's "
                    "shared data page says %d." % (d["windows_build"], v[2]))
        if source == "dump header":
            out["dtb_note"] = (
                "The dump header's page table base: the address space "
                "that was current when the dump was written, which may "
                "be any process's. The kernel image reads the same through "
                "every process's tables; session space and user space are "
                "that process's own.")
        return out
    if _identify_linux(phys, out):
        return out
    if records:
        out["findings"].append(
            "A Windows kernel's debug record (%s) is in this image, but no "
            "page table maps it from a kernel image that names it, so the "
            "kernel is not identified." % ", ".join(
                sorted({"%s/%s%X" % (r[1], r[2], r[3]) for r in records})))
        return out
    banners = linux_banners(phys)
    if banners:
        found = getattr(phys, "strata_linux_found", [])
        out.update(os="Linux", linux_banners=[b for b, _ in banners])
        out["findings"].append(
            "Linux kernel version string(s) found in memory: %s. %s"
            % ("; ".join(b for b, _ in banners[:3]),
               "More than one kernel's own record of itself checks out (%s), "
               "and none is chosen for analysis." % "; ".join(
                   k.key for k in found) if found else
               "No kernel's own record of itself (vmcoreinfo) with page "
               "tables that agree with it was found, so its processes can't "
               "be read. Strata reads x86-64 kernels only."))
        return out
    out["findings"].append(
        "No operating system was identified in this image.")
    return out
