"""Files cached in memory (engine/memfiles.py) on Windows-like memory built
node by node: a process maps a file whose data section has two
subsections, with pages valid, in transition, and not in memory; the
section is found through the process's mapped region, exported with zeros
for the missing page, and a file on a device that is not a disk is left
out."""

import os
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, memfiles, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402
from test_memhandle import (COOKIE, COOKIE_RVA, HDR, TYPES,  # noqa: E402
                            TYPES_RVA, TYPE_TYPE_RVA, ustr)
from test_memvad import PROTECT, PROTECT_RVA, vad_layout  # noqa: E402

EP = 0xFFFF800000400000
VADS = 0xFFFF800000700000
FILES = 0xFFFF800000710000       # objects of the file, one per 0x100
USER = 0x7FF600000000


SCM, VACBS, VIEW = FILES + 0x2000, FILES + 0x3000, FILES + 0x80000


def files_layout(kernel):
    layout = vad_layout(kernel)
    f = lambda off, size, typ="pointer": {  # noqa: E731
        "offset": off, "size": size, "type": typ}
    bits = lambda pos, n: {  # noqa: E731
        "offset": 0, "size": 4, "bits": [pos, n], "type": "bitfield"}
    t = layout["types"]
    t["_FILE_OBJECT"]["fields"]["SectionObjectPointer"] = f(0x28, 8)
    t["_DEVICE_OBJECT"] = {"size": 0x150, "fields": {
        "DeviceType": f(0x48, 4, "unsigned long")}}
    t["_SECTION_OBJECT_POINTERS"] = {"size": 0x18, "fields": {
        "DataSectionObject": f(0, 8), "SharedCacheMap": f(8, 8),
        "ImageSectionObject": f(0x10, 8)}}
    t["_CONTROL_AREA"]["fields"].update({
        "Segment": f(0, 8), "u": f(0x38, 4, "<anonymous-tag>")})
    t["_MMSECTION_FLAGS"] = {"size": 4, "fields": {"Image": bits(5, 1)}}
    t["_SEGMENT"] = {"size": 0x48, "fields": {
        "ControlArea": f(0, 8),
        "SizeOfSegment": f(0x18, 8, "unsigned long long")}}
    t["_SUBSECTION"] = {"size": 0x38, "fields": {
        "ControlArea": f(0, 8), "SubsectionBase": f(8, 8),
        "NextSubsection": f(0x10, 8),
        "PtesInSubsection": f(0x2C, 4, "unsigned long"),
        "NumberOfFullSectors": f(0x30, 4, "unsigned long"),
        "StartingSector": f(0x34, 4, "unsigned long")}}
    t["_SHARED_CACHE_MAP"] = {"size": 0x200, "fields": {
        "FileSize": f(8, 8, "_LARGE_INTEGER"),
        "SectionSize": f(0x20, 8, "_LARGE_INTEGER"),
        "Vacbs": f(0x58, 8)}}
    t["_VACB"] = {"size": 0x28, "fields": {
        "BaseAddress": f(0, 8), "SharedCacheMap": f(8, 8),
        "Overlay": f(0x10, 8, "<anonymous-tag>")}}
    return layout


class CachedFiles(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, device_type=7, broken_segment=False, last=None,
              start=2, count=2, cache=None, program=None):
        p, kbase, _ = build.windows_like("x64")
        for va in (EP, VADS, FILES, FILES + 0x1000, TYPES):
            p.map(va)
        p.write_virtual(kbase + COOKIE_RVA, bytes([COOKIE]))
        p.write_virtual(kbase + PROTECT_RVA,
                        struct.pack("<32I", *PROTECT))
        type_obj = {}
        for name, index in (("Type", 2), ("File", 7)):
            at = TYPES + index * 0x100
            ustr(p, at + 0x10, name, at + 0x80)
            p.write_virtual(kbase + TYPES_RVA + index * 8,
                            struct.pack("<Q", at))
            type_obj[name] = at
            header = at - HDR
            p.write_virtual(header + 0x18, bytes(
                [2 ^ COOKIE ^ ((header >> 8) & 0xFF)]))
        p.write_virtual(kbase + TYPE_TYPE_RVA,
                        struct.pack("<Q", type_obj["Type"]))
        ca, sub1, sub2, seg = FILES, FILES + 0x100, FILES + 0x140, \
            FILES + 0x200
        sop, dev, protos = FILES + 0x300, FILES + 0x380, FILES + 0x1000
        fo = FILES + 0x600
        header = fo - HDR
        p.write_virtual(header + 0x18, bytes(
            [7 ^ COOKIE ^ ((header >> 8) & 0xFF)]))
        ustr(p, fo + 0x58, "\\Users\\jo\\notes.txt", fo + 0x200)
        p.write_virtual(fo + 8, struct.pack("<Q", dev))
        p.write_virtual(dev + 0x48, struct.pack("<I", device_type))
        p.write_virtual(fo + 0x28, struct.pack("<Q", sop))
        p.write_virtual(sop, struct.pack("<QQQ", ca, 0, 0))
        p.write_virtual(ca, struct.pack("<Q", seg))
        p.write_virtual(ca + 0x40, struct.pack("<Q", fo | 0x5))
        p.write_virtual(seg, struct.pack(
            "<Q", ca + (0x10 if broken_segment else 0)))
        p.write_virtual(seg + 0x18, struct.pack("<Q", 0x4000))
        # The file's four pages: page 0 valid, 1 not in memory (first
        # subsection); page 2 in transition, 3 valid (second subsection).
        pages = [p.alloc() for _ in range(4)]
        for i, pa in enumerate(pages):
            p.write(pa, bytes([0x41 + i]) * 0x1000)
        entries = [pages[0] | 0x1, 0, pages[2] | 0x800,
                   (pages[3] if last is None else last) | 0x1]
        if program:                     # {page: whether it is in memory}
            entries = [pages[i] | 1 if program[i] else 0 for i in range(4)]
            p.write_virtual(sub1 + 0x30, struct.pack("<I", 3))
            p.write_virtual(sub2 + 0x30, struct.pack("<I", 15))
        p.write_virtual(protos, struct.pack("<4Q", *entries))
        p.write_virtual(sub1, struct.pack("<QQQ", ca, protos, sub2))
        p.write_virtual(sub1 + 0x2C, struct.pack("<I", 2))
        p.write_virtual(sub1 + 0x34, struct.pack("<I", 0))
        p.write_virtual(sub2, struct.pack("<QQQ", ca, protos + 16, 0))
        p.write_virtual(sub2 + 0x2C, struct.pack("<I", count))
        p.write_virtual(sub2 + 0x34, struct.pack("<I", start))
        if cache:
            cache(p, sop, pages)
        # The process maps the file: one VAD whose subsection is sub1.
        at = VADS + 0x110
        p.write_virtual(at - 12, b"Vad ")
        vs, ve = USER >> 12, (USER >> 12) + 3
        p.write_virtual(at + 0x18, struct.pack(
            "<IIBB", vs & 0xFFFFFFFF, ve & 0xFFFFFFFF, vs >> 32, ve >> 32))
        p.write_virtual(at + 0x30, struct.pack("<II", 1 << 7, 0))
        p.write_virtual(at + 0x48, struct.pack("<Q", sub1))
        p.write_virtual(EP + 0x7D8, struct.pack("<Q", at))
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        layout = files_layout(ident["kernel"])
        layout["types"]["_CONTROL_AREA"]["size"] = 0x100
        proc = {"eprocess": "0x%X" % EP, "dtb": ident["dtb"],
                "name": "notepad.exe", "pid": 4242}
        return img, ident, layout, proc, "0x%X" % fo

    def test_section_pages_in_memory(self):
        img, ident, layout, proc, fo = self.build()
        r = memfiles.cached_files(img, ident, layout, [proc])
        self.assertEqual(len(r["files"]), 1)
        f = r["files"][0]
        self.assertEqual(f["name"], "\\Users\\jo\\notes.txt")
        self.assertEqual(f["file_object"], fo)
        self.assertEqual(f["reached"], ["mapped in notepad.exe (PID 4242)"])
        s = f["sections"]
        self.assertEqual([(x["kind"], x["size"], x["pages_in_memory"],
                           x["pages_not"]) for x in s],
                         [("data", 0x4000, 3, 1)])

    def test_export_fills_missing_page_with_zeros(self):
        img, ident, layout, proc, fo = self.build()
        data, have, name = memfiles.read_section(img, ident, layout, fo,
                                                 "data")
        self.assertEqual(name, "\\Users\\jo\\notes.txt")
        self.assertEqual(len(data), 0x4000)
        self.assertEqual(data[:0x1000], b"A" * 0x1000)
        self.assertEqual(data[0x1000:0x2000], bytes(0x1000))
        self.assertEqual(data[0x2000:], b"C" * 0x1000 + b"D" * 0x1000)
        self.assertEqual(have, [(0, 0x1000), (0x2000, 0x2000)])
        note = memfiles.coverage_note(name, fo, "data", len(data), have,
                                      "mem.lime")
        self.assertIn("0x0 0x1000\n0x2000 0x2000\n", note)
        self.assertIsNone(memfiles.read_section(img, ident, layout, fo,
                                                "image"))

    def test_page_at_an_address_the_image_does_not_hold(self):
        img, ident, layout, proc, fo = self.build(last=0x7F000000)
        data, have, _name = memfiles.read_section(img, ident, layout, fo,
                                                  "data")
        self.assertEqual(len(data), 0x4000)
        self.assertEqual(data[0x3000:], bytes(0x1000))
        self.assertEqual(have, [(0, 0x1000), (0x2000, 0x1000)])
        r = memfiles.cached_files(img, ident, layout, [proc])
        self.assertTrue(any("1 pages counted as in memory" in f
                            for f in r["findings"]))

    def test_far_offsets_are_streamed_or_named(self):
        """A subsection far into the file: the copy is made in pieces, and
        pages past the export limit are named, not silently dropped."""
        img, ident, layout, proc, fo = self.build(start=0x1000)
        s = memfiles.find_section(img, ident, layout, fo, "data")
        self.assertEqual(s["size"], 0x1002000)
        self.assertEqual(s["left_out"], [])
        pieces = list(memfiles.section_bytes(img, s))
        self.assertLessEqual(max(map(len, pieces)), 1 << 20)
        self.assertEqual(sum(map(len, pieces)), s["size"])
        self.assertEqual(pieces[-1], b"D" * 0x1000)
        with mock.patch.object(memfiles, "MAX_EXPORT", 0x1001000):
            s = memfiles.find_section(img, ident, layout, fo, "data")
        self.assertEqual(s["size"], 0x1001000)
        self.assertEqual(s["left_out"], [0x1001000])
        note = memfiles.coverage_note("n", fo, "data", s["size"], s["have"],
                                      "mem.lime", s["left_out"])
        self.assertIn("In memory but not exported", note)
        self.assertIn("\n0x1001000\n", note)

    def test_overlapping_pages_end_where_the_next_begins(self):
        img, ident, layout, proc, fo = self.build()
        pages = memfiles._Files.pages

        def closer(files, ca):
            got, missing = pages(files, ca)
            return [(off if off < 0x3000 else 0x2200, pa)
                    for off, pa in got], missing
        with mock.patch.object(memfiles._Files, "pages", closer):
            data, have, _name = memfiles.read_section(img, ident, layout, fo,
                                                      "data")
        self.assertEqual(data[0x2000:], b"C" * 0x200 + b"D" * 0x1000)
        self.assertEqual(have, [(0, 0x1000), (0x2000, 0x1200)])

    def test_what_a_program_fills_in_itself_is_not_in_its_file(self):
        """The first section takes two pages in memory, and three sectors in
        the file, where the second section follows it."""
        for second, want, held in (
                (True, b"A" * 0x600 + b"C" * 0x1000 + b"D" * 0x1000,
                 [(0, 0x2600)]),
                (False, b"A" * 0x600 + bytes(0x1000) + b"D" * 0x1000,
                 [(0, 0x600), (0x1600, 0x1000)])):
            img, ident, layout, proc, fo = self.build(
                start=3, program=[True, True, second, True])
            with mock.patch.object(memfiles._Files, "is_image",
                                   lambda self, ca: True):
                data, have, _name = memfiles.read_section(
                    img, ident, layout, fo, "data")
                r = memfiles.cached_files(img, ident, layout, [proc])
            self.assertEqual((data, have), (want, held))
            s = r["files"][0]["sections"][0]
            self.assertEqual((s["pages_in_memory"], s["pages_not"]),
                             (2 + second, 1 - second))

    def test_section_with_impossibly_many_entries_is_reported(self):
        img, ident, layout, proc, fo = self.build(count=0xFFFFFFFF)
        r = memfiles.cached_files(img, ident, layout, [proc])
        self.assertEqual(r["files"][0]["sections"][0]["pages_in_memory"], 1)
        self.assertTrue(any("bigger than Strata follows" in f
                            for f in r["findings"]))

    def test_device_that_is_not_a_disk_is_left_out(self):
        img, ident, layout, proc, fo = self.build(device_type=0x11)
        r = memfiles.cached_files(img, ident, layout, [proc])
        self.assertEqual(r["files"], [])
        self.assertIn("1 file objects were left out", r["findings"][0])

    def test_segment_not_pointing_back_is_refused(self):
        img, ident, layout, proc, fo = self.build(broken_segment=True)
        r = memfiles.cached_files(img, ident, layout, [proc])
        self.assertEqual(r["files"], [])
        self.assertIsNone(memfiles.read_section(img, ident, layout, fo,
                                                "data"))

    # --- the Windows file cache --------------------------------------------

    @staticmethod
    def cache_of(view_pages, file_size=0x3800, back=SCM, at=0, index=0,
                 section=0x40000):
        """A shared cache map with one view of the file at 256 KB unit
        `index`, holding {page number: the data section's page number, or
        None for a page of its own}."""
        def add(p, sop, pages):
            for va in (SCM, VACBS, VACBS + 0x1000):
                p.map(va)
            p.write_virtual(sop + 8, struct.pack("<Q", SCM))
            p.write_virtual(SCM + 8, struct.pack("<Q", file_size))
            p.write_virtual(SCM + 0x20, struct.pack("<Q", section))
            p.write_virtual(SCM + 0x58, struct.pack("<Q", VACBS))
            table = VACBS
            if section > 32 << 20:      # two levels of 128 entries
                table = VACBS + 0x1000
                p.write_virtual(VACBS + (index >> 7) * 8,
                                struct.pack("<Q", table))
            vacb = SCM + 0x300
            p.write_virtual(table + (index & 127) * 8,
                            struct.pack("<Q", vacb))
            p.write_virtual(vacb, struct.pack(
                "<QQQ", VIEW, back, (index << 18) + at + 3))
            for n, same in view_pages.items():
                pa = p.alloc() if same is None else pages[same]
                p.map(VIEW + n * 0x1000, pa)
                if same is None:
                    p.write(pa, bytes([0x61 + n]) * 0x1000)
        return add

    def listed(self, **kw):
        img, ident, layout, proc, fo = self.build(**kw)
        r = memfiles.cached_files(img, ident, layout, [proc])
        return (r["files"][0]["sections"], " ".join(r["findings"]),
                (img, ident, layout, fo, "cache"))

    def test_cache_holding_only_the_sections_pages_adds_no_row(self):
        sections, findings, at = self.listed(
            cache=self.cache_of({0: 0, 2: 2}))
        self.assertEqual([x["kind"] for x in sections], ["data"])
        self.assertIn("for 1 file(s)", findings)
        self.assertIn("adds no rows", findings)
        # The views can still be read by themselves.
        self.assertEqual(memfiles.read_section(*at)[1],
                         [(0, 0x1000), (0x2000, 0x1000)])

    def test_page_only_in_the_cache_is_listed_and_exported(self):
        # Page 1 is not in the data section; page 5 lies past the end of
        # the file, so it is not the file's.
        sections, findings, at = self.listed(
            cache=self.cache_of({0: 0, 1: None, 5: None}))
        self.assertEqual(
            [(x["kind"], x["size"], x["pages_in_memory"], x["pages_not"],
              x.get("pages_only_here")) for x in sections],
            [("data", 0x4000, 3, 1, None), ("cache", 0x3800, 2, 2, 1)])
        self.assertIn("holds 1 page(s)", findings)
        data, have, name = memfiles.read_section(*at)
        self.assertEqual(data, b"A" * 0x1000 + b"b" * 0x1000)
        self.assertEqual(have, [(0, 0x2000)])
        self.assertIn("Section: cache (the Windows file cache",
                      memfiles.coverage_note(name, at[3], "cache", len(data),
                                             have, "mem.lime"))

    def test_view_index_of_a_file_over_32_mb(self):
        # View 300 is entry 44 of the third second-level table.
        big = 300 << 18
        sections, _findings, _at = self.listed(cache=self.cache_of(
            {1: None}, file_size=big + 0x2000, index=300,
            section=big + 0x40000))
        img, ident, layout, fo, _kind = _at
        self.assertEqual(sections[1]["pages_only_here"], 1)
        f = memfiles._Files(img, ident, layout)
        pages, _missing = f.cache_pages(f.cache_map(int(fo, 16)))
        self.assertEqual([off for off, _pa in pages], [big + 0x1000])

    def test_views_that_do_not_check_out_are_left_out(self):
        for bad in ({"back": SCM + 0x100}, {"at": 0x40000}):
            sections, findings, at = self.listed(
                cache=self.cache_of({1: None}, **bad))
            self.assertEqual([x["kind"] for x in sections], ["data"])
            self.assertIn("1 view(s) of the Windows file cache were left "
                          "out", findings)
            self.assertIsNone(memfiles.read_section(*at))

    def test_looping_view_index_ends(self):
        def loop(p, sop, pages):
            self.cache_of({}, file_size=1 << 50, section=1 << 50)(
                p, sop, pages)
            p.write_virtual(VACBS, struct.pack("<128Q", *[VACBS] * 128))
        with mock.patch.object(memfiles, "MAX_INDEX_TABLES", 64):
            sections, findings, _at = self.listed(cache=loop)
        self.assertEqual([x["kind"] for x in sections], ["data"])
        self.assertIn("bigger than Strata follows", findings)

    def test_layout_without_the_cache_map_says_so(self):
        img, ident, layout, proc, _fo = self.build(
            cache=self.cache_of({1: None}))
        del layout["types"]["_VACB"]
        r = memfiles.cached_files(img, ident, layout, [proc])
        self.assertEqual([x["kind"] for x in r["files"][0]["sections"]],
                         ["data"])
        self.assertIn("it was not read", r["findings"][-1])

    def test_export_name_keeps_only_the_last_part(self):
        self.assertEqual(
            memfiles.export_name("\\..\\Windows\\a:b.dll", "0xFF", "image"),
            "a_b.dll.0xff.image")
        self.assertEqual(memfiles.export_name(None, "0x1", "data"),
                         "file.0x1.data")


if __name__ == "__main__":
    unittest.main()
