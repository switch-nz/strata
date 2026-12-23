"""Windows 8 and later hibernation files (engine/hiberfile.py), and what
reading memory from one needs (engine/memvirt.py): files built here set
by set, with the header laid out as the Windows 11 26300 kernel's public
symbols give it; pages on the standby list that the file leaves out, read
from the page file through the page frame database; and kernel entries
the hibernation code converted."""

import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, hiberfile, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402
from test_memimage import pattern  # noqa: E402

PAGE = 4096
WIN11 = "ntkrnlmp.pdb/C29EBFB06B78B3C020DCA66D99713F9E1"


class ModernHiberFiles(unittest.TestCase):

    RANGES = [(0x1000, 0x9E000), (0x100000, 0x41000), (0x800000, 0x3000)]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, name="hiberfil.sys", memory=pattern, ranges=None, **kw):
        p = os.path.join(self.tmp, name)
        build.write_modern_hiberfil(p, memory, ranges or self.RANGES, **kw)
        return p

    def open(self, path):
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        return img

    def test_layout_comes_from_the_kernel_table(self):
        lays = hiberfile.header_layouts()
        builds = [b for bs in lays.values() for b in bs]
        self.assertIn(WIN11, builds)
        lay = next(dict(k) for k, v in lays.items() if WIN11 in v)
        self.assertEqual(lay, build.MODERN_HIBER)

    def test_every_kind_of_set(self):
        img = self.open(self.write(kinds=("plain", "huffman", "stored")))
        self.assertIsInstance(img, hiberfile.ModernHiberFile)
        self.assertEqual([(a, n) for a, _, n in img.runs], self.RANGES)
        for at, n in self.RANGES:
            self.assertEqual(img.read_at(at, n), pattern(at, n))
        self.assertEqual(img.read_at(0, PAGE), bytes(PAGE))
        self.assertEqual(img.present(0x800000 - 8, 16), [(0x800000, 8)])
        d = img.details
        total = sum(n for _, n in self.RANGES) // PAGE
        self.assertEqual(d["pages"], total)
        self.assertEqual(d["boot_section_pages"] + d["kernel_section_pages"],
                         total)
        self.assertIn(WIN11, img.header_builds)
        self.assertEqual(img.findings, [])

    def test_counts_that_do_not_add_up_are_refused(self):
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(self.write(damage="count"))
        self.assertIn("does not match the layout", str(cm.exception))

    def test_resumed_file_is_refused(self):
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(self.write(signature=b"wake"))
        self.assertIn("resumed", str(cm.exception))

    def test_set_that_does_not_decompress(self):
        img = self.open(self.write(damage="data"))
        self.assertEqual(img.read_at(0x1000, 16 * PAGE), bytes(16 * PAGE))
        self.assertEqual(img.present(0x1000, PAGE), [])
        self.assertTrue(any("do not decompress" in f for f in img.findings))
        self.assertEqual(img.read_at(0x100000, PAGE),
                         pattern(0x100000, PAGE))

    def test_secure_pages_are_reported(self):
        img = self.open(self.write(secure_pages=12))
        self.assertTrue(any("secure kernel" in f for f in img.findings))

    def test_kernel_must_be_a_build_whose_layout_read_the_header(self):
        p, kbase, facts = build.windows_like("x64")
        ranges = [(0x100000, p.next - 0x100000)]
        path = self.write("w.sys", memory=bytes(p.mem), ranges=ranges)
        # Read with the 26300 layout; the memory's kernel is another
        # build, so nothing is analysed.
        ident = memvirt.identify(self.open(path))
        self.assertIsNone(ident["kernel"])
        self.assertTrue(any("another build's offsets" in f
                            for f in ident["findings"]))
        # The same file, read with that build's own layout.
        key = "ntkrnlmp.pdb/%s%X" % (facts["guid"], facts["age"])
        lay = tuple(sorted(build.MODERN_HIBER.items()))
        img = hiberfile.ModernHiberFile(path, open(path, "rb"),
                                        layouts={lay: [key]})
        self.addCleanup(img.close)
        ident = memvirt.identify(img)
        self.assertEqual(ident["kernel"]["symbol_key"], key)


# --- pages a hibernation file leaves out ---------------------------------------

KBASE = 0xFFFFF80070000000
PFN_RVA = 0x3000
PFN_DB = 0xFFFFF80071000000
SELF = 0x1ED


def self_map(va):
    """The virtual address of `va`'s page table entry, through the
    self-referencing entry at SELF."""
    v = (SELF << 39) | ((va & 0xFFFFFFFFFFFF) >> 9 & 0x7FFFFFFFF8)
    return v | 0xFFFF000000000000


class PagesLeftOut(unittest.TestCase):
    """A page table in transition whose frame is not in the image, with
    its copy in the page file where the page frame database says."""

    USER = 0x200000

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def build(self, owner_ok=True, converted=False):
        p = build.PagedMemory("x64", self_index=SELF)
        for i in range(4):
            p.map(KBASE + i * PAGE)
        db = [p.map(PFN_DB + i * PAGE) for i in range(64)]
        p.write_virtual(KBASE + PFN_RVA, struct.pack("<Q", PFN_DB))
        # The user page table: two pages in it, one in the page file, one
        # in transition in memory (a table leaves the working set only
        # once none of its entries is valid). Its frame is left out.
        resident = p.map(self.USER + PAGE, state="transition")
        p.write(resident, b"R" * PAGE)
        p.unmapped(self.USER, (7 << 32) | 0x80)        # page file page 7
        last = len(p.LEVELS["x64"]) - 1
        pde = p._slot(self.USER, last - 1)
        table = p._get(pde) & 0x000FFFFFFFFFF000
        pt = bytes(p.mem[table:table + PAGE])
        p._set(pde, table | 0x800 | 0x80)               # in transition
        # Its _MMPFN: PteAddress = the entry that names it (the PDE, by
        # the self map), OriginalPte = page file page 3.
        frame = table >> 12
        entry_va = self_map(self_map(self.USER))
        pfn = struct.pack("<QQQ", 0, entry_va if owner_ok else
                          entry_va + 8, (3 << 32) | 0x80)
        at = frame * 0x30
        p.write_virtual(PFN_DB + at, pfn + bytes(0x30 - len(pfn)))
        if converted:
            # A kernel page the hibernation code marked: not valid, its
            # frame kept, HiberVerifyConverted (bit 2) and Prototype set.
            slot = p._slot(KBASE + 3 * PAGE, last)
            p._set(slot, (p._get(slot) & ~1) | 0x4 | 0x400)
            p.write(p.expect[KBASE + 3 * PAGE][0], b"K" * PAGE)
        p.map(KBASE + 8 * PAGE)          # something after the table
        pagefile = bytearray(8 * PAGE)
        pagefile[3 * PAGE:4 * PAGE] = pt
        pagefile[7 * PAGE:8 * PAGE] = b"P" * PAGE
        ranges = [(0x100000, table - 0x100000),
                  (table + PAGE, p.next - table - PAGE)]
        path = os.path.join(self.tmp, "m.lime")
        build.write_lime(path, bytes(p.mem), ranges)
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        layout = {"pointer_size": 8,
                  "symbols": {"MmPfnDatabase": PFN_RVA},
                  "types": {
                      "_MMPFN": {"size": 0x30, "fields": {
                          "PteAddress": {"offset": 8},
                          "OriginalPte": {"offset": 0x10}}},
                      "_MMPTE_PROTOTYPE": {"fields": {
                          "HiberVerifyConverted": {"bits": [2, 1]},
                          "Prototype": {"bits": [10, 1]}}},
                      "_MMPTE_SOFTWARE": {"fields": {
                          "PageFileLow": {"bits": [12, 4]},
                          "PageFileHigh": {"bits": [32, 32]}}}}}
        ident = {"mode": "x64", "dtb": "0x%X" % p.dtb,
                 "kernel": {"base": KBASE}}

        class File:
            size = len(pagefile)

            def read_at(self, off, n):
                return bytes(pagefile[off:off + n])
        pf = memvirt.PageFiles({0: File()}, layout)
        memvirt.attach_pagefiles(img, pf)
        memvirt.attach_pfn(img, memvirt.PfnDatabase(img, ident, layout))
        return img, p, layout

    def test_table_read_from_the_page_file(self):
        img, p, _ = self.build()
        pg = memvirt.Paging(img, p.dtb, "x64")
        self.assertEqual(pg.read_present(self.USER, PAGE), b"P" * PAGE)
        self.assertEqual(pg.read_present(self.USER + PAGE, PAGE), b"R" * PAGE)
        states = {va: s for va, _, n, s in pg.walk(self.USER,
                                                    self.USER + 2 * PAGE)}
        self.assertEqual(states, {self.USER: "pagefile",
                                  self.USER + PAGE: "transition"})

    def test_not_read_when_the_frame_belongs_to_another_entry(self):
        img, p, _ = self.build(owner_ok=False)
        pg = memvirt.Paging(img, p.dtb, "x64")
        with self.assertRaises(memvirt.Unavailable) as cm:
            pg.translate(self.USER)
        self.assertIn("not captured", cm.exception.reason)

    def test_not_read_without_page_files(self):
        img, p, _ = self.build()
        memvirt.attach_pagefiles(img, None)
        pg = memvirt.Paging(img, p.dtb, "x64")
        self.assertIsNone(pg.read_present(self.USER, PAGE))

    def test_converted_kernel_entries_only_in_hibernation_files(self):
        img, p, layout = self.build(converted=True)
        va = KBASE + 3 * PAGE
        memvirt.attach_hiber_converted(img, layout)   # not a hiberfil
        self.assertIsNone(memvirt.Paging(img, p.dtb, "x64")
                          .read_present(va, PAGE))
        img.header_builds = ["test"]
        memvirt.attach_hiber_converted(img, layout)
        pg = memvirt.Paging(img, p.dtb, "x64")
        self.assertEqual(pg.read_present(va, PAGE), b"K" * PAGE)
        self.assertEqual(pg.translate(va)[2], "valid")


if __name__ == "__main__":
    unittest.main()
