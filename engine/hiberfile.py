"""Hibernation files of Windows 8 and later (hiberfil.sys), as memory.

When Windows hibernates it writes the machine's physical memory to
hiberfil.sys. Since Windows 8 the file holds two runs of "compression sets"
(the boot section, which the boot loader restores, and the kernel section,
which the kernel restores itself). Each set is:

  * a 32-bit header: the number of page descriptors in its low 8 bits (1 to
    16), the size of the set's data in bits 8 to 28, and in bit 30 whether
    that data is Xpress Huffman ([MS-XCA] 2.2) rather than plain Xpress
    LZ77 ([MS-XCA] 2.4). Data as long as its pages is stored as it is;
  * that many 64-bit page descriptors: a physical page number in the top
    60 bits and, in the low 4, how many pages follow it (0 to 15);
  * the data: the described pages, one after another, compressed together.

The set layout is from Sylve, Marziale and Richard, "Modern Windows
Hibernation File Analysis" (Digital Investigation, 2017); it is not a
structure Microsoft's symbols describe, and it was checked on hibernation
files from a known machine (tests/knownstate): every set's pages add up to
the header's counts exactly, and each set decompresses to exactly its pages.

Where the runs start and how many pages each holds come from the header
page, a PO_MEMORY_IMAGE, whose layout Microsoft's public kernel symbols do
describe. The file does not say which kernel wrote it, so every kernel
build in Strata's structure table (engine/kernels) is tried; a layout is
used only when both runs it describes add up exactly. The builds that give
that layout are recorded, and engine/memvirt.py identify() refuses the
image when the kernel found in its memory is not one of them: the header
was then read with another build's offsets, which Strata never relies on.

Not read: the secure section (pages of the secure kernel, encrypted with a
key that does not leave the machine), which is reported when present.
Pages that were free when the machine hibernated are not in the file and
read as absent. Pages decompress on demand, a set at a time; a set that
does not decompress is reported and its pages read as absent.
"""

import json
import os
import struct

from . import kernelsyms, lzxpress
from .memimage import PAGE, HiberFile, MemImageError

SIGNATURES = (b"HIBR", b"hibr")
SET_HEADER = 4
DESC = 8
MAX_DESCS = 16
MAX_SETS = 1 << 22


def header_layouts(table_dir=None):
    """{layout: [kernel builds]}: the header offsets each x64 kernel build
    in Strata's table gives, a layout being a sorted tuple of (name,
    offset)."""
    table_dir = table_dir or kernelsyms.TABLE_DIR
    out = {}
    try:
        names = sorted(os.listdir(table_dir))
    except OSError:
        return out
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(table_dir, name), encoding="utf-8") as fh:
                t = json.load(fh)
        except (OSError, ValueError):
            continue
        if t.get("pointer_size") != 8:
            continue
        types = t.get("types") or {}
        img = (types.get("PO_MEMORY_IMAGE") or {}).get("fields") or {}
        perf = (types.get("_PO_HIBER_PERF") or {}).get("fields") or {}
        need = ("Signature", "PageSize", "NumPagesForLoader",
                "FirstBootRestorePage", "FirstKernelRestorePage", "PerfInfo")
        if not all(n in img for n in need) or \
                not all(n in perf for n in ("BootPagesProcessed",
                                            "KernelPagesProcessed")):
            continue
        at = img["PerfInfo"]["offset"]
        lay = {"page_size": img["PageSize"]["offset"],
               "loader_pages": img["NumPagesForLoader"]["offset"],
               "first_boot": img["FirstBootRestorePage"]["offset"],
               "first_kernel": img["FirstKernelRestorePage"]["offset"],
               "boot_pages": at + perf["BootPagesProcessed"]["offset"],
               "kernel_pages": at + perf["KernelPagesProcessed"]["offset"]}
        if "SystemTime" in img:
            lay["system_time"] = img["SystemTime"]["offset"]
        if "FirstSecureRestorePage" in img and \
                "SecurePagesProcessed" in perf:
            lay["first_secure"] = img["FirstSecureRestorePage"]["offset"]
            lay["secure_pages"] = at + perf["SecurePagesProcessed"]["offset"]
        out.setdefault(tuple(sorted(lay.items())), []).append(t["key"])
    return out


def is_modern(head):
    """A hibernation file header that is not the Windows XP layout (whose
    page size is at 0x14)."""
    from .memimage import HIBER_SIGNATURES
    return head[:4] in HIBER_SIGNATURES and len(head) >= 0x18 and \
        struct.unpack_from("<I", head, 0x14)[0] != PAGE


class ModernHiberFile(HiberFile):
    """A Windows 8 or later hibernation file as a physical address space."""

    FORMAT = "Windows hibernation file (Windows 8 and later)"

    def __init__(self, path, fh, layouts=None):
        # The XP reader's setup is not wanted: only the shared file state.
        super(HiberFile, self).__init__(path, fh)
        self._fh.seek(0)
        head = self._fh.read(PAGE)
        if len(head) < PAGE:
            raise MemImageError(
                "The file ends inside the hibernation file's header page.",
                "The file is truncated; obtain a complete copy.")
        if head[:4] not in SIGNATURES:
            raise MemImageError(
                "This hibernation file's header is not that of a file "
                "waiting to be resumed (signature %r)." % head[:4],
                "A machine that resumed marks its hibernation file as used; "
                "it is not read.")
        self._sets = {}         # data offset -> (pages, size, huffman)
        self._pages = {}        # physical page number -> (data offset, index)
        self._cache = {}
        self._cache_order = []
        self.bad_blocks = 0
        self._bad = set()
        self._bad_pages = 0
        self._first_bad = None
        layouts = header_layouts() if layouts is None else layouts
        found = []
        for lay, builds in sorted(layouts.items()):
            got = self._try(head, dict(lay))
            if got is not None:
                found.append((got, builds))
        if not found:
            raise MemImageError(
                "This hibernation file's header does not match the layout "
                "of any Windows 8 or later kernel build in Strata's "
                "structure table (%d checked)." % sum(
                    len(b) for b in layouts.values()),
                "Hibernation files of Windows Vista and 7, and of builds "
                "not in the table, are not read; offsets are never borrowed "
                "from another build.")
        maps = {tuple(sorted(g[0].items())) for g, _ in found}
        if len(maps) > 1:
            raise MemImageError(
                "The layouts of several kernel builds each read this "
                "hibernation file's header, with different results.",
                "Which build wrote it cannot be told from the header; it "
                "is not read.")
        (pages, sets, info), _ = found[0]
        self._pages, self._sets = pages, sets
        self.header_builds = sorted(b for _, bs in found for b in bs)
        d = self.details
        d.update(info)
        d["signature"] = head[:4].decode("latin-1")
        d["header_layout_builds"] = ", ".join(self.header_builds)
        runs = []
        for pn in sorted(self._pages):
            if runs and runs[-1][0] + runs[-1][2] == pn * PAGE:
                runs[-1][2] += PAGE
            else:
                runs.append([pn * PAGE, 0, PAGE])
        self.runs = [tuple(r) for r in runs]
        self._starts = [r[0] for r in self.runs]
        self.size = runs[-1][0] + runs[-1][2] if runs else 0
        self.mapped = len(self._pages) * PAGE
        d["pages"] = len(self._pages)

    # --- the header and the two runs of sets ---------------------------------

    def _try(self, head, lay):
        """(pages, sets, details) when `lay` reads the header and both runs
        add up exactly, else None."""
        def q(name):
            return struct.unpack_from("<Q", head, lay[name])[0] \
                if lay.get(name) is not None and lay[name] + 8 <= PAGE \
                else None
        if lay["page_size"] + 4 > PAGE or struct.unpack_from(
                "<I", head, lay["page_size"])[0] != PAGE:
            return None
        loader, boot_pages = q("loader_pages"), q("boot_pages")
        kernel_pages = q("kernel_pages")
        if None in (loader, boot_pages, kernel_pages) or \
                loader != boot_pages:
            return None
        pages, sets = {}, {}
        for first, count in ((q("first_boot"), boot_pages),
                             (q("first_kernel"), kernel_pages)):
            if not first or not count or \
                    not self._run(first, count, pages, sets):
                return None
        info = {"boot_section_pages": boot_pages,
                "kernel_section_pages": kernel_pages}
        if lay.get("system_time") is not None:
            from .memimage import _filetime
            st = _filetime(q("system_time"))
            if st:
                info["system_time"] = st
        secure = q("secure_pages") if lay.get("secure_pages") else 0
        if secure:
            info["secure_section_pages"] = secure
            self.findings.append(
                "%d pages of the secure kernel (virtualization-based "
                "security) are in this hibernation file encrypted, with a "
                "key that does not leave the machine; they are not read."
                % secure)
        return pages, sets, info

    def _run(self, first, count, pages, sets):
        """Follow one run of sets from file page `first` until `count`
        pages; False if any set is not well formed or the sum is not
        exact."""
        off = first * PAGE
        done = 0
        n = 0
        while done < count:
            n += 1
            if n > MAX_SETS:
                return False
            self._fh.seek(off)
            raw = self._fh.read(SET_HEADER + MAX_DESCS * DESC)
            if len(raw) < SET_HEADER:
                return False
            word, = struct.unpack_from("<I", raw, 0)
            descs = word & 0xFF
            size = (word >> 8) & 0x1FFFFF
            if not 1 <= descs <= MAX_DESCS or not size or \
                    len(raw) < SET_HEADER + descs * DESC:
                return False
            data = off + SET_HEADER + descs * DESC
            if data + size > self.file_size:
                return False
            index = 0
            for i in range(descs):
                d, = struct.unpack_from("<Q", raw, SET_HEADER + i * DESC)
                for j in range((d & 0xF) + 1):
                    pages[(d >> 4) + j] = (data, index)
                    index += 1
            if size > index * PAGE:
                return False
            sets[data] = (index, size, bool(word >> 30 & 1))
            done += index
            off = data + size
        return done == count

    # --- reading -------------------------------------------------------------

    def _page(self, pn):
        where = self._pages.get(pn)
        if where is None:
            return None
        off, index = where
        pages = self._cache.get(off)
        if pages is None:
            count, size, huffman = self._sets[off]
            want = count * PAGE
            with self._io_lock:
                self._fh.seek(off)
                raw = self._fh.read(size)
            try:
                if size == want:
                    data = raw
                elif huffman:
                    data = lzxpress.decompress(raw, want)
                else:
                    data = lzxpress.decompress_plain(raw, want)
            except ValueError:
                data = b""
            if len(data) != want:
                self._note_bad_block(off, count)
                pages = b""
            else:
                pages = data
            self._cache[off] = pages
            self._cache_order.append(off)
            if len(self._cache_order) > 1024:
                self._cache.pop(self._cache_order.pop(0), None)
        chunk = pages[index * PAGE:(index + 1) * PAGE]
        return chunk if len(chunk) == PAGE else None
