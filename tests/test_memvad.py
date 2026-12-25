"""Process memory regions (engine/memvad.py) on Windows-like memory built
node by node: a Windows 10 style VAD tree (balanced nodes, flags split
over two words, protections through the kernel's MmProtectToValue), a
mapped file, private regions both writable and executable with and
without content, and a branch of the tree that was not captured."""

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

from engine import ewf, memvad, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402
from test_memhandle import (COOKIE, COOKIE_RVA, HDR, TYPES,  # noqa: E402
                            TYPES_RVA, TYPE_TYPE_RVA, handle_layout, ustr)

PROTECT_RVA = 0x5E00
EP = 0xFFFF800000400000
VADS = 0xFFFF800000700000        # one VAD per 0x100, pool header before
FILES = 0xFFFF800000710000       # control area, subsection, file object
USER = 0x7FF600000000            # the regions' own pages
BIG = 0x7FF700000000

# winnt.h values by the kernel's protection index (as MmProtectToValue).
PROTECT = [0x01, 0x02, 0x10, 0x20, 0x04, 0x08, 0x40, 0x80] * 4


def vad_layout(kernel):
    layout = handle_layout(kernel, new=True)
    f = lambda off, size, typ="pointer": {  # noqa: E731
        "offset": off, "size": size, "type": typ}
    bits = lambda pos, n: {  # noqa: E731
        "offset": 0, "size": 4, "bits": [pos, n], "type": "bitfield"}
    t = layout["types"]
    t["_EPROCESS"]["fields"]["VadRoot"] = f(0x7D8, 8, "_RTL_AVL_TREE")
    t["_RTL_AVL_TREE"] = {"size": 8, "fields": {"Root": f(0, 8)}}
    t["_RTL_BALANCED_NODE"] = {"size": 24, "fields": {
        "Left": f(0, 8), "Right": f(8, 8),
        "ParentValue": f(16, 8, "unsigned long long")}}
    t["_MMVAD_SHORT"] = {"size": 0x40, "fields": {
        "VadNode": f(0, 24, "_RTL_BALANCED_NODE"),
        "StartingVpn": f(0x18, 4, "unsigned long"),
        "EndingVpn": f(0x1C, 4, "unsigned long"),
        "StartingVpnHigh": f(0x20, 1, "unsigned char"),
        "EndingVpnHigh": f(0x21, 1, "unsigned char"),
        "u": f(0x30, 4, "<anonymous-tag>"),
        "u1": f(0x34, 4, "<anonymous-tag>")}}
    t["_MMVAD_FLAGS"] = {"size": 4, "fields": {
        "VadType": bits(4, 3), "Protection": bits(7, 5),
        "PrivateMemory": bits(20, 1)}}
    t["_MMVAD_FLAGS1"] = {"size": 4, "fields": {
        "CommitCharge": bits(0, 31), "MemCommit": bits(31, 1)}}
    t["_MMVAD"] = {"size": 0x88, "fields": {"Subsection": f(0x48, 8)}}
    t["_SUBSECTION"] = {"size": 0x38, "fields": {"ControlArea": f(0, 8)}}
    t["_CONTROL_AREA"] = {"size": 0x80, "fields": {
        "FilePointer": f(0x40, 8, "_EX_FAST_REF")}}
    t["_EX_FAST_REF"] = {"size": 8, "fields": {
        "RefCnt": {"offset": 0, "size": 8, "bits": [0, 4],
                   "type": "bitfield"}}}
    t["_POOL_HEADER"] = {"size": 16, "fields": {
        "PoolTag": f(4, 4, "unsigned long")}}
    layout["symbols"]["MmProtectToValue"] = PROTECT_RVA
    return layout


class Regions(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, lost_branch=False, loop=False, big=False,
              reused=False, newer=False, other=None,
              commit=1):
        p, kbase, _ = build.windows_like("x64")
        for va in (EP, VADS, FILES, TYPES):
            p.map(va)
        p.write_virtual(kbase + COOKIE_RVA, bytes([COOKIE]))
        p.write_virtual(kbase + PROTECT_RVA,
                        struct.pack("<32I", *PROTECT))
        # The types the file check needs: 2 Type, 7 File.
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
        # The mapped file: control area -> file object (a File object).
        ca, sub, fo = FILES, FILES + 0x100, FILES + 0x400
        header = fo - HDR
        p.write_virtual(header + 0x18, bytes(
            [7 ^ COOKIE ^ ((header >> 8) & 0xFF)]))
        ustr(p, fo + 0x58, "\\Windows\\System32\\ntdll.dll", fo + 0x200)
        p.write_virtual(ca + 0x40, struct.pack("<Q", fo | 0x5))
        p.write_virtual(sub, struct.pack("<Q", ca))

        def vad(n, start, pages, index, private, commit, tag, left=0,
                right=0):
            at = VADS + n * 0x100 + 0x10
            p.write_virtual(at - 16 + 4, tag)
            p.write_virtual(at, struct.pack("<QQ", left, right))
            vs, ve = start >> 12, (start >> 12) + pages - 1
            p.write_virtual(at + 0x18, struct.pack(
                "<IIBB", vs & 0xFFFFFFFF, ve & 0xFFFFFFFF, vs >> 32,
                ve >> 32))
            p.write_virtual(at + 0x30, struct.pack(
                "<II", (index << 7) | (private << 20), commit))
            if not private:
                p.write_virtual(at + 0x48, struct.pack("<Q", sub))
            return at

        # Three regions: a mapped DLL (read-only), private RWX holding
        # code, private RWX holding nothing; and a fourth, private RWX
        # with content, under a branch that may be lost.
        code, empty, far = USER, USER + 0x10000, USER + 0x20000
        for va in (code, code + 0x1000, empty, far):
            p.map(va)
        # Two executable, not writable regions holding code: one whose
        # page was written (dirty), one clean.
        written, clean = USER + 0x30000, USER + 0x40000
        p.map(written, flags=0x63)
        p.map(clean, flags=0x23)
        p.write_virtual(written, b"\x90" * 16)
        p.write_virtual(clean, b"\x90" * 16)
        p.write_virtual(code, b"MZ\x90\x00" + b"\xcc" * 60)
        p.write_virtual(far, b"\xe8\x00\x00\x00\x00")
        a = vad(1, USER - 0x100000, 16, 1, 0, 0, b"Vad ")
        f = vad(6, clean, 1, 3, 1, 1, b"VadS")
        e = vad(5, written, 1, 3, 1, 1, b"VadS", right=f)
        d = vad(4, far, 1, 6, 1, 1, b"VadS", right=e)
        if loop:
            # The last region's right link leads back to the root.
            p.write_virtual(f + 8, struct.pack("<Q", VADS + 0x210))
        if reused:
            # Its left link leads to memory that holds something else.
            p.write_virtual(f, struct.pack("<Q", vad(
                7, 0, 0x10000, 6, 1, 1, b"NpFr", right=a)))
        if other is not None:
            # Its right link leads to a region at `other`, which hangs from
            # one in another process's tree.
            g = vad(8, other, 1, 4, 1, 1, b"VadS")
            p.write_virtual(g + 16, struct.pack("<Q", VADS + 0x910))
            p.write_virtual(f + 8, struct.pack("<Q", g))
        if big:
            # 8 GiB reserved, one page of it in memory near its end: past
            # the first 65,536 pages, where a page-by-page look gave up.
            g = vad(7, BIG, 1 << 21, 6, 1, 1, b"VadS")
            p.write_virtual(f + 8, struct.pack("<Q", g))
            p.map(BIG + (6 << 30))
            p.write_virtual(BIG + (6 << 30), b"\xe9\x00\x00")
        c = vad(3, empty, 1, 6, 1, commit, b"VadS",
                right=0xFFFF800000990000 if lost_branch else d)
        b = vad(2, code, 2, 6, 1, 2, b"VadS", left=a, right=c)
        p.write_virtual(EP + 0x7D8, struct.pack("<Q", b))
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        layout = vad_layout(ident["kernel"])
        if newer:
            # As in Windows 11 24H2: no second word of flags.
            t = layout["types"]
            t["_MMVAD_SHORT"]["fields"]["CommitCharge"] = {
                "offset": 0x34, "size": 4, "bits": [0, 31],
                "type": "bitfield"}
            del t["_MMVAD_SHORT"]["fields"]["u1"], t["_MMVAD_FLAGS1"]
        return memvad.process_regions(
            img, ident, layout, {"eprocess": "0x%X" % EP,
                                 "dtb": ident["dtb"]})

    def test_regions_in_address_order(self):
        r = self.build()
        self.assertEqual(r["findings"], [])
        got = [(g["start"], g["end"], g["protection"], g["private"],
                g["commit"], g["tag"], g["file"]) for g in r["regions"]]
        self.assertEqual(got, [
            ("0x%X" % (USER - 0x100000), "0x%X" % (USER - 0xF0001),
             "PAGE_READONLY", False, 0, "Vad ",
             "\\Windows\\System32\\ntdll.dll"),
            ("0x%X" % USER, "0x%X" % (USER + 0x1FFF),
             "PAGE_EXECUTE_READWRITE", True, 2, "VadS", None),
            ("0x%X" % (USER + 0x10000), "0x%X" % (USER + 0x10FFF),
             "PAGE_EXECUTE_READWRITE", True, 1, "VadS", None),
            ("0x%X" % (USER + 0x20000), "0x%X" % (USER + 0x20FFF),
             "PAGE_EXECUTE_READWRITE", True, 1, "VadS", None),
            ("0x%X" % (USER + 0x30000), "0x%X" % (USER + 0x30FFF),
             "PAGE_EXECUTE_READ", True, 1, "VadS", None),
            ("0x%X" % (USER + 0x40000), "0x%X" % (USER + 0x40FFF),
             "PAGE_EXECUTE_READ", True, 1, "VadS", None)])

    def test_injected_code_needs_content(self):
        r = self.build()
        sus = r["suspicious"]
        self.assertEqual([(g["start"], g["reason"]) for g in sus],
                         [("0x%X" % USER, "writable"),
                          ("0x%X" % (USER + 0x20000), "writable"),
                          ("0x%X" % (USER + 0x30000), "written")])
        self.assertEqual(sus[2]["written_page"], "0x%X" % (USER + 0x30000))
        self.assertTrue(sus[0]["mz"])
        self.assertTrue(sus[0]["bytes"].startswith("4d5a9000"))
        self.assertFalse(sus[1]["mz"])

    def test_lost_branch_is_counted(self):
        r = self.build(lost_branch=True)
        self.assertEqual(len(r["regions"]), 3)
        self.assertIn("not in the captured memory", r["findings"][0])

    def test_link_back_into_the_tree_is_reported(self):
        r = self.build(loop=True)
        self.assertEqual(len(r["regions"]), 6)
        self.assertIn("1 link(s) of this process's region tree lead back",
                      r["findings"][0])

    def test_link_to_memory_that_holds_something_else(self):
        r = self.build(reused=True)
        self.assertEqual(r["regions"], self.build()["regions"])
        self.assertIn("to something that is not a region", r["findings"][0])

    def test_link_into_another_process_is_not_followed(self):
        r = self.build(other=USER - 0x10000)        # out of its place too
        self.assertEqual(r["regions"], self.build()["regions"])
        self.assertIn("is one of another process", r["findings"][0])

    def test_region_that_moved_in_the_tree_is_listed(self):
        r = self.build(other=USER + 0x50000)        # in its place
        self.assertEqual(len(r["regions"]), 7)
        self.assertEqual(r["findings"], [])

    def test_pages_committed_in_newer_windows(self):
        self.assertEqual([g["commit"] for g in
                          self.build(newer=True)["regions"]],
                         [0, 2, 1, 1, 1, 1])

    def test_commit_charge_that_is_a_mark(self):
        for newer, mark in ((True, 0xFFFFFFFD), (False, 0x7FFFFFFF)):
            r = self.build(newer=newer, commit=mark)
            self.assertIsNone(r["regions"][2]["commit"])

    def test_content_deep_in_a_large_region_is_found(self):
        r = self.build(big=True)
        self.assertEqual(r["findings"], [])
        self.assertIn(("0x%X" % BIG, "writable"),
                      [(g["start"], g["reason"]) for g in r["suspicious"]])

    def test_region_not_checked_to_its_end_is_reported(self):
        with mock.patch.object(memvad, "MAX_CHECK_PAGES", 0):
            r = self.build()
        self.assertEqual(r["suspicious"], [])
        self.assertIn("5 region(s) that may run code", r["findings"][0])

    def test_protection_names(self):
        self.assertEqual(memvad.protection_name(0x40),
                         "PAGE_EXECUTE_READWRITE")
        self.assertEqual(memvad.protection_name(0x204),
                         "PAGE_READWRITE|PAGE_NOCACHE")
        self.assertIsNone(memvad.protection_name(0))


if __name__ == "__main__":
    unittest.main()
