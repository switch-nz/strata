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
        "StartingSector": f(0x34, 4, "unsigned long")}}
    return layout


class CachedFiles(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, device_type=7, broken_segment=False, last=None,
              start=2, count=2):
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
        p.write_virtual(protos, struct.pack("<4Q", *entries))
        p.write_virtual(sub1, struct.pack("<QQQ", ca, protos, sub2))
        p.write_virtual(sub1 + 0x2C, struct.pack("<I", 2))
        p.write_virtual(sub1 + 0x34, struct.pack("<I", 0))
        p.write_virtual(sub2, struct.pack("<QQQ", ca, protos + 16, 0))
        p.write_virtual(sub2 + 0x2C, struct.pack("<I", count))
        p.write_virtual(sub2 + 0x34, struct.pack("<I", start))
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

    def test_export_name_keeps_only_the_last_part(self):
        self.assertEqual(
            memfiles.export_name("\\..\\Windows\\a:b.dll", "0xFF", "image"),
            "a_b.dll.0xff.image")
        self.assertEqual(memfiles.export_name(None, "0x1", "data"),
                         "file.0x1.data")


if __name__ == "__main__":
    unittest.main()
