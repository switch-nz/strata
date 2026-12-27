import hashlib
import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, memimage, volume                        # noqa: E402
import imagebuild_memory as build                               # noqa: E402

PAGE = 0x1000
MiB = 1 << 20


def pattern(at, n):
    """Every 8 bytes hold their own physical address: any misplaced page
    shows up as the wrong number."""
    first = at - at % 8
    words = b"".join(struct.pack("<Q", a | 1 << 63)
                     for a in range(first, at + n + 8, 8))
    return words[at - first:at - first + n]


RANGES = [(0x1000, 0x9E000), (0x100000, 0x200000), (0x800000, 0x3000)]


class MemoryImages(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def check_placed(self, img, ranges=RANGES):
        self.assertTrue(img.memory)
        self.assertEqual([(p, n) for p, _, n in img.runs], ranges)
        for at, n in ranges:
            self.assertEqual(img.read_at(at, n), pattern(at, n))
            # Straddling the start: the byte before is absent unless the
            # previous range ends exactly there.
            before = img.read_at(at - 16, 32) if at >= 16 else None
            if before is not None and img.present(at - 16, 16) == []:
                self.assertEqual(before[:16], b"\0" * 16)
                self.assertEqual(before[16:], pattern(at, 16))
        self.assertEqual(img.present(0, 0x1000), [])
        self.assertEqual(img.read_at(0x0, 0x1000), b"\0" * 0x1000)
        self.assertEqual(img.mapped, sum(n for _, n in ranges))

    def test_lime(self):
        p = self.path("a.lime")
        build.write_lime(p, pattern, RANGES)
        img = ewf.open_image(p)
        self.assertIsInstance(img, memimage.LimeImage)
        self.check_placed(img)
        self.assertEqual(img.size, 0x803000)
        self.assertEqual(img.info()["format"], "LiME memory image")
        img.close()

    def test_complete_dumps(self):
        for wide in (True, False):
            p = self.path("c%d.dmp" % wide)
            build.write_complete_dump(p, pattern, RANGES, wide=wide)
            img = ewf.open_image(p)
            self.assertIsInstance(img, memimage.CrashDump)
            self.check_placed(img)
            d = img.details
            self.assertEqual(d["bits"], 64 if wide else 32)
            self.assertEqual(d["dump_type"], "complete memory dump")
            self.assertEqual(d["windows_build"], 19041)
            self.assertEqual(d["directory_table_base"], "0x1AD000")
            self.assertEqual(img.findings, [])
            img.close()

    def test_bitmap_dumps(self):
        for wide, kernel in ((True, False), (False, True)):
            p = self.path("b%d%d.dmp" % (wide, kernel))
            build.write_bitmap_dump(p, pattern, RANGES, 0x1000, wide=wide,
                                    kernel=kernel)
            img = ewf.open_image(p)
            self.check_placed(img)
            self.assertEqual(img.size, 0x1000 * PAGE)
            self.assertEqual(img.details["bitmap_pages"],
                             sum(n for _, n in RANGES) // PAGE)
            self.assertEqual(any("kernel memory dump" in f
                                 for f in img.findings), kernel)
            img.close()

    def test_page_count_of_a_64_bit_header_is_8_bytes(self):
        p = self.path("n.dmp")
        build.write_complete_dump(p, pattern, RANGES, pages=(1 << 32) + 7)
        img = ewf.open_image(p)
        self.assertEqual(len(img.findings), 1)
        self.assertIn("says 4294967303 pages", img.findings[0])
        img.close()

    def test_live_kernel_dump(self):
        p = self.path("live.dmp")
        build.write_bitmap_dump(p, pattern, RANGES, 0x1000, kernel=True,
                                live=True)
        img = ewf.open_image(p)
        self.check_placed(img)
        self.assertEqual(img.details["dump_type"],
                         "live kernel dump (bitmap)")
        self.assertIn("kept running", img.findings[0])
        self.assertIn("kernel memory dump", img.findings[1])
        img.close()

    def test_page_range_dumps(self):
        # The list need not be in address order.
        for dump_type, name in ((8, "kernel"), (9, "kernel and user"),
                                (10, "complete")):
            p = self.path("r%d.dmp" % dump_type)
            build.write_range_dump(p, pattern, RANGES[::-1], dump_type)
            img = ewf.open_image(p)
            self.check_placed(img)
            self.assertEqual(img.details["dump_type"],
                             name + " memory dump (page ranges)")
            self.assertEqual(["kernel memory dump" in f
                              for f in img.findings],
                             [True] if dump_type == 8 else [])
            img.close()

    def test_damaged_page_range_dumps(self):
        p = self.path("bad.dmp")
        build.write_range_dump(p, pattern, RANGES, 10, pages=3)
        img = ewf.open_image(p)
        self.assertIn("says 3 pages in all", img.findings[0])
        img.close()
        build.write_range_dump(p, pattern, RANGES, 10, truncate=0x2050)
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(p)
        self.assertIn("ends inside the page range list", str(cm.exception))
        build.write_range_dump(p, pattern, [(PAGE, 2 * PAGE),
                                            (2 * PAGE, PAGE)], 10)
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(p)
        self.assertIn("both hold physical address 0x2000", str(cm.exception))
        for at, value, words in (
                (0x2004, b"XXXX", "missing or damaged"),
                (0x2020, struct.pack("<I", 1 << 30), "not plausible"),
                (0x2030, struct.pack("<Q", 1 << 60), "past the end")):
            build.write_range_dump(p, pattern, RANGES, 10)
            with open(p, "r+b") as fh:
                fh.seek(at)
                fh.write(value)
            with self.assertRaises(ewf.UnsupportedContainer) as cm:
                ewf.open_image(p)
            self.assertIn(words, str(cm.exception))

    def test_scattered_bitmap(self):
        ranges = [(a, PAGE) for a in range(PAGE, MiB, 3 * PAGE)]
        p = self.path("s.dmp")
        build.write_bitmap_dump(p, pattern, ranges, 300)
        img = ewf.open_image(p)
        self.check_placed(img, [r for r in ranges if r[0] < 300 * PAGE])
        img.close()

    def test_bitmap_bigger_than_the_file_is_refused_unread(self):
        """A damaged page count can claim a bitmap of any size; it is
        checked against the file before anything is read."""
        p = os.path.join(self.tmp, "huge.dmp")
        build.write_bitmap_dump(p, pattern, [(0, PAGE)], 0x1000)
        with open(p, "r+b") as fh:
            head = fh.read(0x2040)
            at = head.index(struct.pack("<Q", 0x1000), 0x2000)
            for off, v in ((at, 1 << 40), (0x2020, 1 << 50)):
                fh.seek(off)
                fh.write(struct.pack("<Q", v))
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(p)
        self.assertIn("ends inside the page bitmap", str(cm.exception))

    def test_bits_past_bitmap_size_place_nothing(self):
        p = self.path("odd.dmp")
        build.write_bitmap_dump(p, pattern, [(0, 8 * PAGE)], 5)
        img = ewf.open_image(p)
        self.assertEqual([(a, n) for a, _, n in img.runs], [(0, 5 * PAGE)])
        self.assertTrue(any("3 pages" in f or "bitmap marks" in f
                            for f in img.findings))
        img.close()

    def test_truncated_dump_reports_and_reads_absent(self):
        p = self.path("t.dmp")
        build.write_complete_dump(p, pattern, RANGES,
                                  truncate=0x2000 + 0x9E000 + 0x1000)
        img = ewf.open_image(p)
        self.assertEqual([(a, n) for a, _, n in img.runs],
                         [(0x1000, 0x9E000), (0x100000, 0x1000)])
        self.assertTrue(any("shorter than its header" in f
                            for f in img.findings))
        self.assertEqual(img.read_at(0x101000, 16), b"\0" * 16)
        img.close()

    def test_trailing_bytes_reported(self):
        p = self.path("tr.dmp")
        build.write_complete_dump(p, pattern, RANGES, trailing=b"x" * 100)
        img = ewf.open_image(p)
        self.assertTrue(any(f.startswith("100 bytes follow")
                            for f in img.findings))
        img.close()

    def test_page_count_mismatch_reported(self):
        p = self.path("pc.dmp")
        build.write_complete_dump(p, pattern, RANGES, pages=3)
        img = ewf.open_image(p)
        self.assertTrue(any("header says 3 pages" in f for f in img.findings))
        img.close()

    def test_refusals(self):
        cases = []
        p = self.path("k.dmp")
        build.write_complete_dump(p, pattern, RANGES)
        with open(p, "r+b") as fh:
            fh.seek(0xF98)
            fh.write(struct.pack("<I", 2))
        cases.append((p, "kernel memory dump"))
        p = self.path("r.dmp")
        build.write_complete_dump(p, pattern, RANGES)
        with open(p, "r+b") as fh:
            fh.seek(0x88)
            fh.write(struct.pack("<I", 0xFFFFFFFF))
        cases.append((p, "run table cannot hold"))
        p = self.path("o.dmp")
        build.write_complete_dump(p, pattern, [(0x100000, 0x2000),
                                               (0x1000, 0x1000)])
        cases.append((p, "inside or before"))
        p = self.path("bm.dmp")
        build.write_bitmap_dump(p, pattern, RANGES, 0x1000)
        with open(p, "r+b") as fh:
            fh.seek(0x2000)
            fh.write(b"XXXX")
        cases.append((p, "bitmap header is missing"))
        p = self.path("ov.lime")
        build.write_lime(p, pattern, [(0, 0x2000), (0x1000, 0x2000)])
        cases.append((p, "inside or before"))
        p = self.path("v2.lime")
        build.write_lime(p, pattern, [(0, 0x2000)], version=2)
        cases.append((p, "version 2"))
        p = self.path("short.dmp")
        with open(p, "wb") as fh:
            fh.write(b"PAGEDU64" + b"\0" * 100)
        cases.append((p, "ends inside the crash dump header"))
        for path, words in cases:
            with self.subTest(path=os.path.basename(path)):
                with self.assertRaises(ewf.UnsupportedContainer) as cm:
                    ewf.open_image(path)
                self.assertIn(words, str(cm.exception))
                self.assertTrue(str(cm.exception).startswith("Memory image"))

    def test_lime_trailing_junk(self):
        p = self.path("j.lime")
        build.write_lime(p, pattern, [(0, 0x2000)], trailing=b"z" * 40)
        img = ewf.open_image(p)
        self.assertEqual(img.mapped, 0x2000)
        self.assertTrue(any("do not start with a LiME header" in f
                            for f in img.findings))
        img.close()

    def test_verify_hashes_the_file(self):
        p = self.path("h.lime")
        build.write_lime(p, pattern, RANGES)
        img = ewf.open_image(p)
        got = img.verify()
        with open(p, "rb") as fh:
            want = hashlib.md5(fh.read()).hexdigest()
        self.assertEqual(got["computed_md5"], want)
        self.assertIsNone(got["md5_match"])
        img.close()

    def test_volume_scan(self):
        p = self.path("v.lime")
        build.write_lime(p, pattern, RANGES)
        img = ewf.open_image(p)
        v = volume.scan(img)
        self.assertEqual(v["scheme"], "None (memory image)")
        self.assertEqual(len(v["partitions"]), 1)
        part = v["partitions"][0]
        self.assertTrue(part["memory"])
        self.assertIsNone(part["detected"])
        self.assertEqual(part["size"], img.size)
        self.assertEqual(v["memory"]["captured_bytes"], img.mapped)
        img.close()

    def test_windows_header_summary(self):
        p = self.path("w.dmp")
        build.write_complete_dump(p, pattern, RANGES)
        img = ewf.open_image(p)
        v = volume.scan(img)
        self.assertIn("build 19041, x64", v["findings"][0])
        self.assertIn("not yet checked", v["findings"][0])
        img.close()


class HibernationFiles(unittest.TestCase):
    """Windows XP hiberfil.sys: page tables followed by Xpress blocks."""

    RANGES = [(0x1000, 0x9E000), (0x100000, 0x41000), (0x800000, 0x3000)]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, name, **kw):
        p = os.path.join(self.tmp, name)
        build.write_hiberfil(p, pattern, self.RANGES, **kw)
        return p

    def check(self, img):
        self.assertTrue(img.memory)
        self.assertEqual(img.FORMAT, "Windows hibernation file")
        self.assertEqual([(a, n) for a, _, n in img.runs], self.RANGES)
        self.assertEqual(img.mapped, sum(n for _, n in self.RANGES))
        for at, n in self.RANGES:
            self.assertEqual(img.read_at(at, n), pattern(at, n))
            self.assertEqual(img.present(at - 8, 16), [(at, 8)])
        self.assertEqual(img.read_at(0, PAGE), b"\0" * PAGE)
        self.assertEqual(img.bad_blocks, 0)

    def test_with_header(self):
        img = ewf.open_image(self.write("a.sys", raw_blocks=(0, 5)))
        self.check(img)
        self.assertEqual(img.details["signature"], "hibr")
        self.assertIn("system_time", img.details)
        img.close()

    def test_zeroed_header_after_resume(self):
        img = ewf.open_image(self.write("hiberfil.sys", zero_header=True,
                                        ranges_per_table=1, first_table=3))
        self.check(img)
        self.assertIn("zeroed", img.details["signature"])
        self.assertEqual(img.details["first_table_page"], 3)
        img.close()

    def test_damaged_block_reads_absent(self):
        p = self.write("d.sys", ranges_per_table=3)
        with open(p, "r+b") as fh:
            data = fh.read()
            at = data.find(b"\x81\x81xpress", 2 * PAGE)
            fh.seek(at + 0x20)
            fh.write(b"\xff" * 8)      # every item a match, before the start
        img = ewf.open_image(p)
        self.assertEqual(img.read_at(0x1000, PAGE), b"\0" * PAGE)
        self.assertEqual(img.present(0x1000, PAGE), [])
        self.assertEqual(img.bad_blocks, 1)
        self.assertEqual([f for f in img.findings if "decompress" in f],
                         ["1 compressed block(s) read so far do not "
                          "decompress (the first at file offset 0x%X); "
                          "their %d pages read as absent. The file is "
                          "damaged there." % (at, img._bad_pages)])
        self.assertEqual(img.read_at(0x800000, 0x3000),
                         pattern(0x800000, 0x3000))
        img.close()

    def test_refusals(self):
        p = self.write("v.sys")
        with open(p, "r+b") as fh:
            fh.seek(0x14)
            fh.write(struct.pack("<I", 0))
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(p)
        # Not the XP layout: read as a later one, whose header layout no
        # kernel build in the table gives.
        self.assertIn("does not match the layout", str(cm.exception))
        p = os.path.join(self.tmp, "hiberfil.sys")
        with open(p, "wb") as fh:
            fh.write(b"\0" * (PAGE * 4))
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(p)
        self.assertIn("No page table", str(cm.exception))
        p = os.path.join(self.tmp, "short.sys")
        with open(self.write("s.sys"), "rb") as fh:
            head = fh.read(0x40)
        with open(p, "wb") as fh:
            fh.write(head)
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(p)
        self.assertIn("header page", str(cm.exception))

    def test_kernel_found_through_the_file(self):
        from engine import memvirt
        p, kbase, facts = build.windows_like("x86")
        mem = bytes(p.mem)
        ranges = []
        for at in range(0, len(mem), PAGE):
            if any(mem[at:at + PAGE]):
                if ranges and sum(ranges[-1]) == at:
                    ranges[-1][1] += PAGE
                else:
                    ranges.append([at, PAGE])
        path = os.path.join(self.tmp, "hiberfil.sys")
        build.write_hiberfil(path, mem, [tuple(r) for r in ranges],
                             zero_header=True)
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertEqual(ident["mode"], "x86")
            self.assertEqual(ident["kernel"]["guid"], facts["guid"])
            self.assertEqual(volume.scan(img)["scheme"],
                             "None (memory image)")
        finally:
            img.close()

    def test_other_zero_files_stay_disks(self):
        p = os.path.join(self.tmp, "disk.img")
        with open(p, "wb") as fh:
            fh.write(b"\0" * (PAGE * 4))
        img = ewf.open_image(p)
        self.assertFalse(getattr(img, "memory", False))
        img.close()


class Aff4MemoryImages(unittest.TestCase):
    """AFF4 volumes laid out as the pmem imagers write them."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, name, **kw):
        import imagebuild_aff4 as abuild
        kw.setdefault("chunk_size", 0x8000)
        kw.setdefault("chunks_per_segment", 16)
        ranges = kw.pop("ranges", [(at, pattern(at, n)) for at, n in RANGES])
        raw = abuild.build_pmem_memory(ranges, **kw)
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(raw)
        return p

    def test_physical_memory_map(self):
        p = self.write("m.aff4", pagefiles=[(0, "C%3A/pagefile.sys",
                                             b"P" * 0x3000)],
                       files=[("C%3A/Windows/SysNative/ntoskrnl.exe",
                               b"MZ" + b"\0" * 5000)])
        img = ewf.open_image(p)
        self.assertIsInstance(img, memimage.Aff4Memory)
        MemoryImages.check_placed(self, img)
        self.assertEqual(img.size, 0x803000)
        self.assertEqual(img.info()["format"], "AFF4 memory image")
        self.assertEqual(img.info()["memory"]["captured_bytes"],
                         sum(n for _, n in RANGES))
        self.assertEqual(img.details["aff4_stream"],
                         "aff4://33333333-3333-3333-3333-333333333333/"
                         "PhysicalMemory")
        # The page file captured with the memory is offered by number; the
        # copied kernel file is not memory and not a page file.
        self.assertEqual([(pf["number"], pf["size"]) for pf in img.pagefiles],
                         [(0, 0x3000)])
        self.assertEqual(img.pagefiles[0]["stream"].read_at(0x1000, 4),
                         b"PPPP")
        self.assertEqual(img.details["pagefiles"], "C:/pagefile.sys (number 0)")
        # Hashed as the examiner's acquisition hash is: the file.
        v = img.verify()
        with open(p, "rb") as fh:
            self.assertEqual(v["computed_md5"],
                             hashlib.md5(fh.read()).hexdigest())
        self.assertIsNone(v["md5_match"])
        # A memory image is not scanned for partitions.
        parts = volume.scan(img)["partitions"]
        self.assertEqual([x["type"] for x in parts],
                         ["Physical memory (AFF4 memory image)"])
        img.close()

    def test_unreadable_pages_are_absent(self):
        at, n = RANGES[1]
        bad = at + 0x10000
        ranges = [(RANGES[0][0], pattern(*RANGES[0])),
                  (at, pattern(at, bad - at)),
                  (bad + 2 * PAGE, pattern(bad + 2 * PAGE,
                                           at + n - bad - 2 * PAGE)),
                  (RANGES[2][0], pattern(*RANGES[2]))]
        p = self.write("u.aff4", ranges=ranges,
                       unreadable=[(bad, 2 * PAGE)])
        img = ewf.open_image(p)
        self.assertEqual(img.present(bad - PAGE, 4 * PAGE),
                         [(bad - PAGE, PAGE), (bad + 2 * PAGE, PAGE)])
        self.assertEqual(img.present(at, 0x10000), [(at, 0x10000)])
        self.assertEqual(img.details["unreadable"], 2 * PAGE)
        self.assertTrue(any("could not read 8192 bytes (2 pages)" in f
                            for f in img.findings))
        self.assertEqual(img.mapped, sum(n for _, n in RANGES) - 2 * PAGE)
        self.assertEqual(img.read_at(bad + 2 * PAGE, 16),
                         pattern(bad + 2 * PAGE, 16))
        # Absent pages read as zeros, not as AFF4's "UNREADABLEDATA" filler.
        self.assertEqual(img.read_at(bad - 8, 2 * PAGE + 16),
                         pattern(bad - 8, 8) + bytes(2 * PAGE)
                         + pattern(bad + 2 * PAGE, 8))
        img.seek(bad)
        self.assertEqual(img.read(8), bytes(8))
        img.close()

    def test_memory_image_type_and_no_map_size(self):
        p = self.write("t.aff4", category=False, memory_image_type=True,
                       map_size=False)
        img = ewf.open_image(p)
        self.assertIsInstance(img, memimage.Aff4Memory)
        MemoryImages.check_placed(self, img)
        self.assertEqual(img.size, 0x803000)
        self.assertEqual(img.pagefiles, [])
        img.close()

    def test_unreadable_page_file_is_left_out(self):
        import imagebuild_aff4 as abuild
        raw = abuild.build_pmem_memory(
            [(0, pattern(0, 0x2000))], pagefiles=[(1, "pf", b"x" * 100)])
        # Drop the page file's bevy index: the stream cannot be read.
        raw = raw.replace(b"pf/00000000.index", b"pf/0000000X.index")
        p = os.path.join(self.tmp, "b.aff4")
        with open(p, "wb") as fh:
            fh.write(raw)
        img = ewf.open_image(p)
        self.assertEqual(img.pagefiles, [])
        self.assertTrue(any("page file stream" in f for f in img.findings))
        self.assertEqual(img.read_at(0x1000, 8), pattern(0x1000, 8))
        img.close()


class RawRecognition(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def test_interrupt_vector_table(self):
        ivt = b"".join(struct.pack("<HH", 0xAF7E + i % 3, 0xF000)
                       for i in range(256))
        p = self.write("memory.img", ivt + b"\0" * (MiB - len(ivt)))
        img = ewf.open_image(p)
        self.assertIsInstance(img, memimage.RawMemory)
        self.assertEqual(img.read_at(0, 4), ivt[:4])
        self.assertIn("interrupt vector table", img.findings[-1])
        self.assertEqual(volume.scan(img)["scheme"], "None (memory image)")
        img.close()

    @staticmethod
    def low_megabyte(target=0xFFFFF80443229460, tables=0x1AD000):
        """The start of the memory of a PC with UEFI: no interrupt table, and
        at 0x13000 the block Windows starts the other processors from."""
        low = bytearray(2 * MiB)
        low[0x13000:0x13008] = bytes.fromhex("e94d060001000000")
        struct.pack_into("<Q", low, 0x13070, target)
        struct.pack_into("<Q", low, 0x130A0, tables)
        return bytes(low)

    def test_windows_start_block(self):
        img = ewf.open_image(self.write("Mem-1.001", self.low_megabyte()))
        self.assertIsInstance(img, memimage.RawMemory)
        self.assertIn("starts the other processors", img.findings[-1])
        img.close()

    # A PC whose memory from 4 MiB on lies above 4 GiB, 8 MiB in all.
    GAP, SHIFT, FOUR = 4 * MiB, 4096 * MiB - 4 * MiB, 4096 * MiB

    def uefi_memory(self, moved=(0x500000, 0x6AB000)):
        """Its memory as a tool writes it that leaves the gap out. `moved`
        are the offsets of page tables of processes behind the gap."""
        data = bytearray(8 * MiB)
        data[:2 * MiB] = self.low_megabyte()
        own = 0x1ED

        def table(offset, address):
            entries = {0x1F0: self.FOUR + 0x5000, 0x1F8: 0x1AF000,
                       0x1FF: 0x1AE000, own: address}
            for i, to in entries.items():
                struct.pack_into("<Q", data, offset + 8 * i, to | 0x63)
        table(0x1AD000, 0x1AD000)
        table(0x222000, 0x222000)
        for at in moved:
            table(at, at + self.SHIFT)
        data[self.GAP:self.GAP + 5] = b"above"
        data[self.GAP - 5:self.GAP] = b"below"
        return data

    def test_addresses_the_tool_left_out(self):
        img = ewf.open_image(self.write("Mem-1.001", self.uefi_memory()))
        self.assertEqual(img.runs, [(0, 0, self.GAP),
                                    (self.FOUR, self.GAP, 4 * MiB)])
        self.assertEqual(img.size, self.FOUR + 4 * MiB)
        self.assertEqual(img.mapped, 8 * MiB)
        self.assertEqual(img.runs_present(), [(0, self.GAP),
                                              (self.FOUR, 4 * MiB)])
        self.assertEqual(img.read_at(self.GAP - 5, 8), b"below\0\0\0")
        self.assertEqual(img.read_at(self.FOUR - 2, 7), b"\0\0above")
        self.assertEqual(img.present(self.GAP - 1, 9), [(self.GAP - 1, 1)])
        img.seek(-4 * MiB, 2)
        self.assertEqual(img.read(5), b"above")
        self.assertEqual(img.read_at(img.size, 1), b"")
        self.assertIn("left out the addresses 0x400000 to 0xFFFFFFFF",
                      img.findings[-1])
        self.assertEqual(img.info()["memory"]["details"]["left_out"],
                         {"start": self.GAP, "length": self.SHIFT})
        img.close()

    def test_addresses_past_the_end_without_a_reason(self):
        """Cut short, or tables that contradict each other: said, not
        guessed at."""
        two = self.uefi_memory()
        struct.pack_into("<Q", two, 0x500000 + 8 * 0x1ED,
                         (0x500000 + self.SHIFT - 0x10000) | 0x63)
        early = self.uefi_memory((0x300000,))       # before the gap
        for data in (self.uefi_memory(()), two, early):
            img = ewf.open_image(self.write("Mem-1.001", data))
            self.assertEqual(img.runs, [(0, 0, 8 * MiB)])
            self.assertIn("past the end of this file", img.findings[-1])
            img.close()

    def test_no_start_block_without_kernel_code_and_page_tables(self):
        for low in (self.low_megabyte(target=0x7FF612340000),
                    self.low_megabyte(tables=0),
                    self.low_megabyte(tables=0x1AD008)):
            img = ewf.open_image(self.write("Disk-1.001", low))
            self.assertNotIsInstance(img, memimage.RawMemory)
            img.close()

    def test_extension(self):
        p = self.write("capture.vmem", b"\0" * MiB)
        img = ewf.open_image(p)
        self.assertIsInstance(img, memimage.RawMemory)
        img.close()

    def test_disks_stay_disks(self):
        mbr = bytearray(512)
        mbr[0:3] = b"\xEB\x63\x90"
        mbr[510:512] = b"\x55\xAA"
        for name, data in (("disk.raw", bytes(mbr) + b"\0" * MiB),
                           ("zeros.img", b"\0" * MiB),
                           ("disk.bin", os.urandom(4096))):
            p = self.write(name, data)
            img = ewf.open_image(p)
            self.assertFalse(getattr(img, "memory", False), name)
            img.close()


if __name__ == "__main__":
    unittest.main()
