import hashlib
import os
import struct
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, memvirt                                 # noqa: E402
import imagebuild_memory as build                               # noqa: E402

PAGE = 0x1000


class PagingModes(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def image(self, paged, name):
        path = os.path.join(self.tmp, name)
        build.write_lime(path, bytes(paged.mem), [(0, len(paged.mem))])
        return ewf.open_image(path)

    def check_mode(self, mode):
        p, kbase, facts = build.windows_like(mode)
        img = self.image(p, mode + ".lime")
        try:
            paging = memvirt.Paging(img, p.dtb, mode)
            for va, (pa, state) in p.expect.items():
                va = paging.canonical(va)
                if pa is None:
                    with self.assertRaises(memvirt.Unavailable):
                        paging.translate(va)
                    continue
                got = paging.translate(va + 0x123)
                self.assertEqual(got[0], pa + 0x123, hex(va))
                self.assertEqual(got[2], state, hex(va))
            # The walk sees exactly what the builder mapped.
            walked = {}
            for va, pa, n, state in paging.walk():
                for off in range(0, n, PAGE):
                    walked[(va + off) & ((1 << paging.va_bits) - 1)] = (
                        pa + off, state)
            mapped = {va & ((1 << paging.va_bits) - 1): v
                      for va, v in p.expect.items() if v[0] is not None}
            for va, v in mapped.items():
                self.assertEqual(walked.get(va), v, hex(va))
            ident = memvirt.identify(img)
            self.assertEqual(ident["os"], "Windows")
            self.assertEqual(ident["mode"], mode)
            self.assertEqual(ident["dtb"], "0x%X" % p.dtb)
            k = ident["kernel"]
            self.assertEqual(k["base"], paging.canonical(kbase))
            self.assertEqual(k["guid"], facts["guid"])
            self.assertEqual(k["age"], facts["age"])
            # The loose record identifies nothing.
            self.assertEqual(len(ident["kernels"]), 1)
            return paging, ident
        finally:
            img.close()

    def test_x64(self):
        _, ident = self.check_mode("x64")
        self.assertEqual(ident["windows_version"], "10.0 build 19045 (shared data page)")

    def test_pae(self):
        _, ident = self.check_mode("pae")
        self.assertEqual(ident["windows_version"], "5.1 (shared data page)")

    def test_x86(self):
        self.check_mode("x86")

    def test_arm64(self):
        paging, ident = self.check_mode("arm64")
        self.assertEqual(ident["windows_version"],
                         "10.0 build 19045 (shared data page)")
        self.assertEqual(ident["kernel"]["machine"], 0xAA64)
        # The 2 MiB block reads at every offset.
        got = paging.translate(0x40000000 + 0x123456)
        self.assertEqual(got[:2], (0x1000000 + 0x123456, 1 << 21))
        # Entries that are not valid are not read, with the reason.
        for off in (1, 2, 3, 4):
            with self.assertRaises(memvirt.Unavailable) as cm:
                paging.translate(0x10000 + off * PAGE)
            self.assertIn("ARM64", cm.exception.reason)
        self.assertIsNone(paging.dirty(0x10000))

    def test_arm64_descriptor_forms(self):
        """A valid level-0 or level-3 descriptor without bit 1 is not a
        block: it maps nothing."""
        p = build.PagedMemory("arm64")
        p.map(0x200000)
        img = self.image(p, "f.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "arm64")
            self.assertEqual(paging.translate(0x200010)[0],
                             p.expect[0x200000][0] + 0x10)
            slot = p._slot(0x200000, 3)
            p._set(slot, p._get(slot) & ~2)            # bits 1:0 = 01
            img.close()
            img = self.image(p, "g.lime")
            paging = memvirt.Paging(img, p.dtb, "arm64")
            with self.assertRaises(memvirt.Unavailable):
                paging.translate(0x200010)
            self.assertEqual(list(paging.walk(0, 1 << 30)), [])
        finally:
            img.close()

    def test_arm64_crash_dump_header(self):
        p, kbase, _ = build.windows_like("arm64")
        path = os.path.join(self.tmp, "a.dmp")
        build.write_complete_dump(path, bytes(p.mem),
                                  [(0x1000, len(p.mem) - 0x1000)],
                                  dtb=p.dtb, machine=0xAA64)
        img = ewf.open_image(path)
        try:
            self.assertEqual(img.details["machine"], "ARM64")
            ident = memvirt.identify(img)
            self.assertEqual(ident["mode"], "arm64")
            self.assertEqual(ident["dtb_source"], "dump header")
            self.assertEqual(ident["kernel"]["base"], kbase)
        finally:
            img.close()

    def test_x64_kernel_not_taken_for_arm64(self):
        """The same top-level table can read as x64 or ARM64; the kernel's
        own machine decides, so an x64 kernel is never identified as an
        ARM64 one."""
        p, _, _ = build.windows_like("x64")
        img = self.image(p, "m.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "arm64")
            self.assertEqual(memvirt.identify_kernel(img, paging), [])
            self.assertEqual(memvirt.identify(img)["mode"], "x64")
        finally:
            img.close()

    def test_unavailable_reasons(self):
        p, _, _ = build.windows_like("x64")
        img = self.image(p, "r.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "x64")
            reasons = []
            for off in (2, 3, 4):
                with self.assertRaises(memvirt.Unavailable) as cm:
                    paging.translate(0x10000 + off * PAGE)
                reasons.append(cm.exception.reason)
            self.assertIn("page file", reasons[0])
            self.assertIn("prototype", reasons[1])
            self.assertIn("demand zero", reasons[2])
            data, missing = paging.read(0x10000, 3 * PAGE)
            self.assertEqual(missing, [(0x12000, PAGE)])
            self.assertEqual(data[2 * PAGE:], b"\0" * PAGE)
        finally:
            img.close()

    def test_uncaptured_page_table(self):
        p, _, _ = build.windows_like("x64")
        path = os.path.join(self.tmp, "gap.lime")
        # Leave the top-level table out of the capture.
        build.write_lime(path, bytes(p.mem), [(0, p.dtb),
                                              (p.dtb + PAGE,
                                               len(p.mem) - p.dtb - PAGE)])
        img = ewf.open_image(path)
        try:
            paging = memvirt.Paging(img, p.dtb, "x64")
            with self.assertRaises(memvirt.Unavailable) as cm:
                paging.translate(0x10000)
            self.assertIn("not captured", cm.exception.reason)
        finally:
            img.close()

    def test_page_table_that_holds_other_data(self):
        """Its memory was given to something else before it was captured."""
        code = b"".join(hashlib.sha256(b"%d" % i).digest()
                        for i in range(PAGE // 32))
        for mode in ("x64", "pae"):
            p, _, _ = build.windows_like(mode)
            last = len(p.LEVELS[mode]) - 1
            kept = p.map(0x70000000)
            p.map(0x70200000)
            table = p._slot(0x70200000, last) & ~0xFFF
            p.write(table, code)
            # The same mark on all entries, as with memory encryption.
            marked = p._slot(0x70000000, last)
            if mode == "x64":
                p._set(marked, p._get(marked) | 1 << 51)
            img = self.image(p, mode + "-reused.lime")
            try:
                paging = memvirt.Paging(img, p.dtb, mode)
                with self.assertRaises(memvirt.Unavailable) as cm:
                    paging.translate(0x70200000)
                self.assertIn("holds other data now", cm.exception.reason)
                self.assertEqual(paging.reused_tables, {table})
                self.assertEqual(
                    [r[0] for r in paging.walk(0x70000000, 0x70400000)],
                    [0x70000000])
                self.assertEqual(paging.translate(0x70000000)[0] &
                                 0xFFFFFFFF, kept)
            finally:
                img.close()

    def test_pae_top_table_also_named_as_a_directory(self):
        """PAE's 32-byte top table named by a directory entry too, where a
        table is a whole page."""
        p, _, _ = build.windows_like("pae")
        slot = p._slot(0x70000000, 1)
        p._set(slot, p.dtb | 0x63)
        # As a page table, entry 8 (past the 32 bytes) maps a page.
        target = p.alloc()
        p._set(p.dtb + 8 * 8, target | 0x63)
        img = self.image(p, "alias.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "pae")
            paging.translate(0x10000)                 # reads the top table
            self.assertEqual(paging.translate(0x70008000)[0], target)
            self.assertIn((0x70008000, target),
                          [r[:2] for r in paging.walk(0x70008000,
                                                      0x70009000)])
        finally:
            img.close()

    def test_tables_that_point_at_themselves(self):
        """A table every entry of which leads to itself, at each level but
        the last: 512 ** 3 paths that map nothing, walked and searched once
        each."""
        p = build.PagedMemory("x64")
        loop, empty = p.alloc(), p.alloc()
        for i in range(256):
            p._set(p.dtb + i * 8, loop | 0x63)
        for i in range(512):
            p._set(loop + i * 8, loop | 0x63)
        img = self.image(p, "loop.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "x64")
            reads = []
            table = paging._table

            def counted(base, depth=1):
                reads.append(base)
                return table(base, depth)
            paging._table = counted
            self.assertEqual(paging.find_va([empty], 0, 1 << 47), [])
            self.assertLess(len(reads), 100)
        finally:
            img.close()
        for i in range(512):
            p._set(loop + i * 8, empty | 0x63)      # leads on to nothing
        for i in range(512):
            p._set(empty + i * 8, empty | 0x62)     # nothing valid
        img = self.image(p, "loop2.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "x64")
            self.assertEqual(list(paging.walk(0, 1 << 47)), [])
        finally:
            img.close()

    def test_kernel_found_past_many_stale_tables(self):
        """Leftover top-level tables of processes that have exited look
        like the real one and can come before it in memory."""
        p, kbase, _ = build.windows_like("x64")
        top = p.dtb
        real = p.alloc(13)
        for i in range(12):                 # empty but for the self-entry
            at = real + i * PAGE
            p._set(at + 0x1ED * 8, at | 0x63)
        last = real + 12 * PAGE
        p.mem[last:last + PAGE] = p.mem[top:top + PAGE]
        p._set(last + 0x1ED * 8, last | 0x63)
        p.mem[top:top + PAGE] = bytes(PAGE)
        img = self.image(p, "stale.lime")
        try:
            ident = memvirt.identify(img)
            self.assertEqual(ident["dtb"], "0x%X" % last)
            self.assertEqual(ident["kernel"]["base"], kbase)
        finally:
            img.close()

    def test_header_dtb_checked(self):
        p, kbase, _ = build.windows_like("x64")
        path = os.path.join(self.tmp, "d.dmp")
        build.write_complete_dump(path, bytes(p.mem),
                                  [(0x1000, len(p.mem) - 0x1000)],
                                  dtb=p.dtb + PAGE)
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertTrue(any("not a self-referencing" in f
                                for f in ident["findings"]))
            self.assertEqual(ident["dtb"], "0x%X" % p.dtb)
            self.assertIn("scan", ident["dtb_source"])
        finally:
            img.close()

    def test_linux_banner(self):
        mem = bytearray(4 << 20)
        banner = b"Linux version 6.1.0-test (builder@example) (gcc) #1 SMP"
        mem[0x200000:0x200000 + len(banner)] = banner
        path = os.path.join(self.tmp, "l.lime")
        build.write_lime(path, bytes(mem), [(0, len(mem))])
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertEqual(ident["os"], "Linux")
            self.assertEqual(ident["linux_banners"], [banner.decode()])
        finally:
            img.close()

    def test_nothing_identified(self):
        path = os.path.join(self.tmp, "z.lime")
        build.write_lime(path, bytes(1 << 20), [(0, 1 << 20)])
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertIsNone(ident["os"])
        finally:
            img.close()


if __name__ == "__main__":
    unittest.main()


class FakePageFile:
    """A sparse page file: page offset -> 4 KiB."""

    def __init__(self, pages, size=1 << 32):
        self.pages = pages
        self.size = size

    def read_at(self, offset, n):
        base = offset & ~0xFFF
        page = self.pages.get(base, b"\0" * PAGE)
        return page[offset - base:offset - base + n]


def swlayout(mode, win8=False, win10=False):
    """_MMPTE_SOFTWARE as the exact builds' symbols give it."""
    if win10:       # as Windows 10 19041 x64's symbols give it
        f = {"Valid": [0, 1], "PageFileReserved": [1, 1],
             "PageFileAllocated": [2, 1], "SwizzleBit": [4, 1],
             "Protection": [5, 5], "Prototype": [10, 1],
             "Transition": [11, 1], "PageFileLow": [12, 4],
             "UsedPageTableEntries": [16, 10], "PageFileHigh": [32, 32]}
    elif mode == "x86":
        f = {"Valid": [0, 1], "PageFileLow": [1, 4], "Protection": [5, 5],
             "Prototype": [10, 1], "Transition": [11, 1],
             "PageFileHigh": [12, 20]}
    else:
        f = {"Valid": [0, 1], "PageFileLow": [1, 4], "Protection": [5, 5],
             "Prototype": [10, 1], "Transition": [11, 1],
             "PageFileHigh": [32, 32]}
    if win8:
        f["InStore"] = [22, 1]
        f["SwizzleBit"] = [21, 1]
    return {"types": {"_MMPTE_SOFTWARE": {"fields": {
        k: {"bits": v, "offset": 0} for k, v in f.items()}}}}


class PageFile(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def entry(self, mode, number, page):
        high = 12 if mode == "x86" else 32
        return page << high | number << 1 | 0x80     # protection bits too

    def check(self, mode):
        p, _, _ = build.windows_like(mode)
        user = 0x10000
        # The leaf already in the builder: page 0x123 of page file 0.
        leaf = bytes([0xA5]) * PAGE
        at = (0x12300 if mode == "x86" else 0x123) * PAGE
        # A whole page table out in page file 2: its entry for `va` names
        # page 0x77 of page file 1.
        va = 0x20000000
        last = len(p.LEVELS[mode]) - 1
        p._set(p._slot(va, last - 1), self.entry(mode, 2, 0x55))
        table = bytearray(PAGE)
        index = (va >> 12) & ((1 << p.LEVELS[mode][last][1]) - 1)
        struct.pack_into(p.fmt, table, index * p.width,
                         self.entry(mode, 1, 0x77))
        # The next entry names a page in memory: Windows never pages out
        # such a table, so the page file no longer holds it there.
        struct.pack_into(p.fmt, table, (index + 1) * p.width,
                         p.dtb | 0x63)
        far = b"page file one" * 300
        far = far[:PAGE]
        files = {0: FakePageFile({at: leaf}),
                 1: FakePageFile({0x77000: far}),
                 2: FakePageFile({0x55000: bytes(table)})}
        path = os.path.join(self.tmp, mode + ".lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        try:
            # Without the page files: not resident, with the reason.
            paging = memvirt.Paging(img, p.dtb, mode)
            with self.assertRaises(memvirt.Unavailable) as cm:
                paging.translate(user + 2 * PAGE)
            self.assertIn("page file", cm.exception.reason)
            self.assertIsNone(paging.read_present(va, 16))
            # With them, attached to the image as the server does.
            memvirt.attach_pagefiles(
                img, memvirt.PageFiles(files, swlayout(mode)))
            paging = memvirt.Paging(img, p.dtb, mode)
            pa, size, state = paging.translate(user + 2 * PAGE + 5)
            self.assertEqual(pa, ("pagefile", 0, at + 5))
            self.assertEqual(state, "pagefile")
            self.assertEqual(paging.read_present(user + 2 * PAGE, PAGE),
                             leaf)
            self.assertEqual(paging.read_present(va + 13, 20), far[13:33])
            # The walk lists them too.
            walked = {va_: (pa_, st) for va_, pa_, n, st in paging.walk()
                      if st == "pagefile"}
            # (The paged-out page table also shows, once, where the
            # self-map puts page tables.)
            self.assertEqual(walked.pop(paging.canonical(user + 2 * PAGE)),
                             (("pagefile", 0, at), "pagefile"))
            self.assertEqual(walked.pop(paging.canonical(va)),
                             (("pagefile", 1, 0x77000), "pagefile"))
            self.assertEqual(list(walked.values()),
                             [(("pagefile", 2, 0x55000), "pagefile")])
            with self.assertRaises(memvirt.Unavailable) as cm:
                paging.translate(va + PAGE)
            self.assertEqual(cm.exception.reason,
                             memvirt.STALE_PAGEFILE_TABLE)
            self.assertEqual(paging.stale_pagefile_entries, 1)
            # A read across resident and paged-out pages joins them.
            data, missing = paging.read(user + PAGE, 2 * PAGE)
            self.assertEqual(missing, [])
            self.assertEqual(data[PAGE:], leaf)
            # Prototype and demand-zero entries are not page file pages.
            for off in (3, 4):
                with self.assertRaises(memvirt.Unavailable):
                    paging.translate(user + off * PAGE)
            # A page file the examiner did not give: still not resident.
            memvirt.attach_pagefiles(img, memvirt.PageFiles(
                {0: files[0]}, swlayout(mode)))
            paging = memvirt.Paging(img, p.dtb, mode)
            self.assertIsNone(paging.read_present(va, 16))
            self.assertEqual(paging.read_present(user + 2 * PAGE, 4),
                             leaf[:4])
            # A file too short for the offset reads as absent.
            memvirt.attach_pagefiles(img, memvirt.PageFiles(
                {0: FakePageFile({}, size=at)}, swlayout(mode)))
            paging = memvirt.Paging(img, p.dtb, mode)
            self.assertIsNone(paging.read_present(user + 2 * PAGE, 4))
        finally:
            img.close()

    def test_x64(self):
        self.check("x64")

    def test_pae(self):
        self.check("pae")

    def test_x86(self):
        self.check("x86")

    def test_windows10_entries(self):
        # Every entry for a page not in memory has the kernel's invalid-
        # entry mask set; the swizzle bit keeps that bit's real value.
        mask = 0x2000 << 32
        p, _, _ = build.windows_like("x64")
        last = len(p.LEVELS["x64"]) - 1
        base = 0x500000000

        def put(n, entry):
            p._set(p._slot(base + n * PAGE, last), entry)
        put(0, mask | 0x123 << 32 | 0 << 12 | 0x80)        # swizzle clear
        put(1, mask | 0x456 << 32 | 1 << 12 | 0x80 | 0x10)  # swizzle set
        put(2, mask | 0x80)                     # demand zero
        put(3, mask | 1 << 32 | 0x80)           # page 1: a marker
        put(4, 0xFFFFFFFF << 32 | 0x80 | 0x10)  # no location (VAD look-up)
        put(5, mask | 0x77 << 32 | 0x400)       # prototype
        zero_page, one_page = b"\x11" * PAGE, b"\x22" * PAGE
        files = {0: FakePageFile({0x123000: zero_page}),
                 1: FakePageFile({0x2456000: one_page})}
        path = os.path.join(self.tmp, "w10.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        try:
            layout = swlayout("x64", win10=True)
            # Without the mask the page files are not read.
            pf = memvirt.PageFiles(files, layout)
            self.assertIn("mask", pf.why_not)
            # Without page files, the reasons account for the mask.
            memvirt.attach_invalid_mask(img, layout, mask)
            paging = memvirt.Paging(img, p.dtb, "x64")
            reasons = []
            for n in range(5):
                with self.assertRaises(memvirt.Unavailable) as cm:
                    paging.translate(base + n * PAGE)
                reasons.append(cm.exception.reason)
            self.assertEqual(reasons[:2], ["in the page file"] * 2)
            self.assertIn("demand zero", reasons[2])
            self.assertIn("marker", reasons[3])
            self.assertIn("region description", reasons[4])
            # With them: the swizzle-clear entry loses the mask bit, the
            # swizzle-set one keeps it.
            memvirt.attach_pagefiles(img, memvirt.PageFiles(
                files, layout, mask))
            paging = memvirt.Paging(img, p.dtb, "x64")
            self.assertEqual(paging.translate(base)[0],
                             ("pagefile", 0, 0x123000))
            self.assertEqual(paging.translate(base + PAGE + 7)[0],
                             ("pagefile", 1, 0x2456007))
            self.assertEqual(paging.read_present(base, 2 * PAGE),
                             zero_page + one_page)
            for n in (2, 3, 4, 5):
                with self.assertRaises(memvirt.Unavailable):
                    paging.translate(base + n * PAGE)
            walked = [(va, pa) for va, pa, n, st in
                      paging.walk(base, base + 8 * PAGE)
                      if st == "pagefile"]
            self.assertEqual(walked, [(base, ("pagefile", 0, 0x123000)),
                                      (base + PAGE,
                                       ("pagefile", 1, 0x2456000))])
        finally:
            img.close()

    def test_invalid_mask_needs_symbols(self):
        layout = swlayout("x64", win10=True)
        self.assertIsNone(memvirt.invalid_pte_mask(None, {}, layout))
        self.assertEqual(memvirt.invalid_pte_mask(None, {}, swlayout("x64")),
                         0)

    def test_builds_not_read(self):
        pf = memvirt.PageFiles({}, swlayout("x64", win8=True))
        self.assertIn("compressed store", pf.why_not)
        self.assertIsNone(pf.locate(self.entry("x64", 0, 5)))
        pf = memvirt.PageFiles({}, {"types": {}})
        self.assertIn("does not say", pf.why_not)
        p, _, _ = build.windows_like("x64")
        path = os.path.join(self.tmp, "w8.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        try:
            memvirt.attach_pagefiles(img, memvirt.PageFiles(
                {0: FakePageFile({})}, swlayout("x64", win8=True)))
            paging = memvirt.Paging(img, p.dtb, "x64")
            with self.assertRaises(memvirt.Unavailable):
                paging.translate(0x12000)
        finally:
            img.close()
