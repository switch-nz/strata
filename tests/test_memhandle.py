"""Process handles (engine/memhandle.py) on Windows-like memory built entry
by entry: a Windows 10 style table (packed object pointers, a scrambled
type index, optional name headers), one and two level tables, a missing
table page, the table's own end marker, and an older style table (plain
object pointers, a type pointer, a name header offset)."""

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

from engine import ewf, memhandle, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402
from test_memmod import mod_layout  # noqa: E402

TYPES_RVA = 0x5800
COOKIE_RVA = 0x5F00
COOKIE = 0x5A
TYPE_TYPE_RVA = 0x5F80
EP = 0xFFFF800000400000          # the process object
TABLE = 0xFFFF800000410000       # its _HANDLE_TABLE, then the table pages
OBJ = 0xFFFF800000500000         # objects, one per 0x400
TYPES = 0xFFFF800000600000       # _OBJECT_TYPE objects and their names
KEYS = 0xFFFF800000620000        # registry key control blocks
HDR = 0x30                       # _OBJECT_HEADER.Body


def handle_layout(kernel, new=True):
    layout = mod_layout(kernel)
    f = lambda off, size, typ="pointer": {  # noqa: E731
        "offset": off, "size": size, "type": typ}
    t = layout["types"]
    t["_EPROCESS"]["fields"]["ObjectTable"] = f(0x570, 8)
    t["_HANDLE_TABLE"] = {"size": 0x80, "fields": {
        "NextHandleNeedingPool": f(0, 4, "unsigned long"),
        "TableCode": f(8, 8, "unsigned long long"),
        "HandleCount": f(0x10, 4, "long")}}
    if new:
        t["_HANDLE_TABLE_ENTRY"] = {"size": 16, "fields": {
            "ObjectPointerBits": {"offset": 0, "size": 8, "bits": [20, 44],
                                  "type": "bitfield 20:44"},
            "GrantedAccessBits": {"offset": 8, "size": 4, "bits": [0, 25],
                                  "type": "bitfield 0:25"}}}
        t["_OBJECT_HEADER"] = {"size": 0x38, "fields": {
            "TypeIndex": f(0x18, 1, "unsigned char"),
            "InfoMask": f(0x1A, 1, "unsigned char"),
            "Body": f(HDR, 8, "_QUAD")}}
        layout["symbols"]["ObTypeIndexTable"] = TYPES_RVA
        layout["symbols"]["ObHeaderCookie"] = COOKIE_RVA
    else:
        t["_HANDLE_TABLE_ENTRY"] = {"size": 16, "fields": {
            "Object": f(0, 8), "GrantedAccess": f(8, 4, "unsigned long")}}
        t["_OBJECT_HEADER"] = {"size": 0x38, "fields": {
            "Type": f(0x8, 8), "NameInfoOffset": f(0x18, 1, "unsigned char"),
            "Body": f(HDR, 8, "_QUAD")}}
    layout["symbols"]["ObpTypeObjectType"] = TYPE_TYPE_RVA
    t["_OBJECT_TYPE"] = {"size": 0xD8, "fields": {
        "Name": f(0x10, 16, "_UNICODE_STRING")}}
    t["_OBJECT_HEADER_CREATOR_INFO"] = {"size": 0x20, "fields": {}}
    t["_OBJECT_HEADER_NAME_INFO"] = {"size": 0x20, "fields": {
        "Name": f(0x10, 16, "_UNICODE_STRING")}}
    t["_FILE_OBJECT"] = {"size": 0xD8, "fields": {
        "DeviceObject": f(8, 8), "FileName": f(0x58, 16, "_UNICODE_STRING")}}
    t["_CM_KEY_BODY"] = {"size": 0x48, "fields": {
        "KeyControlBlock": f(8, 8)}}
    t["_CM_KEY_CONTROL_BLOCK"] = {"size": 0x128, "fields": {
        "ParentKcb": f(0x18, 8), "NameBlock": f(0x20, 8),
        "Flags": {"offset": 0x28, "size": 4, "bits": [16, 16],
                  "type": "bitfield 16:16"}}}
    t["_CM_NAME_CONTROL_BLOCK"] = {"size": 0x20, "fields": {
        "Compressed": f(0, 1, "unsigned char"),
        "NameLength": f(0x10, 2, "unsigned short"),
        "Name": f(0x12, 2, "array[1] of wchar")}}
    t["_ETHREAD"] = {"size": 0x500, "fields": {"Cid": f(0x478, 16)}}
    t["_CLIENT_ID"] = {"size": 16, "fields": {
        "UniqueProcess": f(0, 8), "UniqueThread": f(8, 8)}}
    return layout


def ustr(p, at, text, where):
    data = text.encode("utf-16-le")
    p.write_virtual(where, data)
    p.write_virtual(at, struct.pack("<HHIQ", len(data), len(data), 0,
                                    where))


class Handles(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, new=True, levels=0, missing_page=False, limit=None,
              stale_entry=False, count=6, unaligned=False,
              repeat=False, reused=False):
        p, kbase, _ = build.windows_like("x64")
        for va in (EP, TABLE, TABLE + 0x1000, TABLE + 0x2000,
                   TABLE + 0x3000, OBJ, OBJ + 0x1000, TYPES, KEYS):
            p.map(va)
        p.write_virtual(kbase + COOKIE_RVA, bytes([COOKIE]))
        # Types by index: 2 Type (the type of types), 7 File, 8 Key,
        # 9 Process, 10 Thread, 11 Event. Each type object has a header of
        # its own whose type is Type.
        kinds = {"Type": 2, "File": 7, "Key": 8, "Process": 9,
                 "Thread": 10, "Event": 11}
        type_obj = {}
        for name, index in kinds.items():
            at = TYPES + index * 0x100
            ustr(p, at + 0x10, name, at + 0x80)
            p.write_virtual(kbase + TYPES_RVA + index * 8,
                            struct.pack("<Q", at))
            type_obj[name] = at
        p.write_virtual(kbase + TYPE_TYPE_RVA,
                        struct.pack("<Q", type_obj["Type"]))
        for at in type_obj.values():
            header = at - HDR
            if new:
                p.write_virtual(header + 0x18, bytes(
                    [2 ^ COOKIE ^ ((header >> 8) & 0xFF)]))
            else:
                p.write_virtual(header + 8,
                                struct.pack("<Q", type_obj["Type"]))
        objs = []

        def obj(n, kind, name_info=None, creator=False):
            header = OBJ + n * 0x400 + 0x100
            if new:
                index = kinds[kind] ^ COOKIE ^ ((header >> 8) & 0xFF)
                mask = (1 if creator else 0) | (2 if name_info else 0)
                p.write_virtual(header + 0x18, bytes([index]))
                p.write_virtual(header + 0x1A, bytes([mask]))
                below = 0x20 + (0x20 if creator else 0)
            else:
                p.write_virtual(header + 8,
                                struct.pack("<Q", type_obj[kind]))
                below = 0x20 if name_info else 0
                p.write_virtual(header + 0x18, bytes([below]))
            if name_info:
                ustr(p, header - below + 0x10, name_info, header + 0x200)
            objs.append(header)
            return header + HDR

        dev = obj(0, "Event", name_info="HarddiskVolume3")
        f = obj(1, "File")
        p.write_virtual(f + 8, struct.pack("<Q", dev))
        ustr(p, f + 0x58, "\\Windows\\x.log", f + 0x100)
        # A key: \REGISTRY\MACHINE\SYSTEM\SELECT, the last name
        # compressed; SYSTEM is where the hive is mounted (hive exit), and
        # the hive's root key below it (hive entry) has a name of its own
        # that is not part of the path.
        key = obj(2, "Key")
        names = (("REGISTRY", True, 0), ("MACHINE", True, 0),
                 ("SYSTEM", True, 2), ("ROOT", False, 4),
                 ("SELECT", False, 0))
        kcbs = [KEYS + i * 0x200 for i in range(len(names))]
        for i, (name, wide, flags) in enumerate(names):
            kcb, block = kcbs[i], kcbs[i] + 0x100
            p.write_virtual(kcb + 0x28, struct.pack("<I", flags << 16))
            data = name.encode("utf-16-le" if wide else "latin-1")
            p.write_virtual(block, bytes([0 if wide else 1]))
            p.write_virtual(block + 0x10, struct.pack("<H", len(data)))
            p.write_virtual(block + 0x12, data)
            p.write_virtual(kcb + 0x20, struct.pack("<Q", block))
            p.write_virtual(kcb + 0x18, struct.pack(
                "<Q", kcbs[i - 1] if i else 0))
        p.write_virtual(key + 8, struct.pack("<Q", kcbs[-1]))
        proc = obj(3, "Process")
        p.write_virtual(proc + 0x440, struct.pack("<Q", 1234))
        p.write_virtual(proc + 0x5A8, b"notepad.exe\0")
        thread = obj(4, "Thread")
        p.write_virtual(thread + 0x478, struct.pack("<QQ", 1234, 5678))
        event = obj(5, "Event", name_info="BaseNamedObjects\\Go",
                    creator=True)
        unnamed = obj(6, "Event")

        def entry(at, header, access):
            if new:
                p.write_virtual(at, struct.pack(
                    "<Q", ((header & 0xFFFFFFFFFFFF) >> 4) << 20))
                p.write_virtual(at + 8, struct.pack("<I", access))
            else:
                p.write_virtual(at, struct.pack("<Q", header | 2))
                p.write_virtual(at + 8, struct.pack("<I", access))

        heads = [b - HDR for b in (f, key, proc, thread, event, unnamed)]
        # A stale entry: its "object" names a type that is not a type.
        stale = OBJ + 7 * 0x400 + 0x100
        if new:
            p.write_virtual(stale + 0x18, bytes(
                [12 ^ COOKIE ^ ((stale >> 8) & 0xFF)]))
            p.write_virtual(kbase + TYPES_RVA + 12 * 8,
                            struct.pack("<Q", OBJ + 0x1800))
        else:
            p.write_virtual(stale + 8, struct.pack("<Q", 0xBAD0B0B0))
        if stale_entry:
            heads.append(stale)
        if reused:                          # an address in no kernel
            heads.append(0x285B05017F00)
        # Entry 0 of a page is the table's own; it holds junk here that
        # must not be read as a handle.
        pages = [TABLE + 0x1000, TABLE + 0x2000]
        p.write_virtual(pages[0], struct.pack("<Q", 0xFFFFFFFFFFFFFFFF))
        if levels == 0:
            for i, h in enumerate(heads):
                entry(pages[0] + (i + 1) * 16, h, 0x1F0000 + i)
            code = pages[0]
        else:
            # Two bottom pages: the first holds three handles; the second
            # (handles from 256 * 4) holds the rest.
            for i, h in enumerate(heads[:3]):
                entry(pages[0] + (i + 1) * 16, h, 0x1F0000 + i)
            for i, h in enumerate(heads[3:]):
                entry(pages[1] + (i + 1) * 16, h, 0x1F0003 + i)
            top = TABLE + 0x3000
            second = 0xFFFF800000900000 if missing_page else pages[1]
            p.write_virtual(top, struct.pack("<QQ", pages[0], second))
            if repeat:
                p.write_virtual(top + 16, struct.pack("<QQ", pages[0],
                                                      top))
            code = top | 1
        if unaligned:
            code += 0x10
        p.write_virtual(TABLE + 8, struct.pack("<Q", code))
        p.write_virtual(TABLE + 0x10, struct.pack("<I", count))
        p.write_virtual(TABLE, struct.pack("<I", limit or 0x100000))
        p.write_virtual(EP + 0x570, struct.pack("<Q", TABLE))
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        layout = handle_layout(ident["kernel"], new)
        return memhandle.process_handles(
            img, ident, layout, {"eprocess": "0x%X" % EP})

    WANT = [("File", "\\Device\\HarddiskVolume3\\Windows\\x.log"),
            ("Key", "\\REGISTRY\\MACHINE\\SYSTEM\\SELECT"),
            ("Process", "notepad.exe (PID 1234)"),
            ("Thread", "TID 5678 in PID 1234"),
            ("Event", "BaseNamedObjects\\Go"),
            ("Event", None)]

    def check(self, r, values):
        self.assertEqual([(h["type"], h["name"]) for h in r["handles"]],
                         self.WANT)
        self.assertEqual([h["handle"] for h in r["handles"]], values)
        self.assertEqual([h["access"] for h in r["handles"]],
                         [0x1F0000 + i for i in range(6)])

    def test_name_that_is_other_data_is_not_shown(self):
        with mock.patch.object(memhandle._Objects, "file_name",
                               lambda self, body: "\\\u4449\x02\0"):
            h = self.build()["handles"][0]
        self.assertEqual((h["type"], h["name"]), ("File", None))
        self.assertIn("holds other data now", h["note"])

    def test_windows_10_style_table(self):
        r = self.build()
        self.assertEqual(r["findings"], [])
        self.check(r, [4, 8, 12, 16, 20, 24])
        self.assertEqual(r["handles"][0]["object"],
                         "0x%X" % (OBJ + 0x400 + 0x100 + HDR))

    def test_stale_entry_is_listed_with_a_note(self):
        for new in (True, False):
            r = self.build(new=new, stale_entry=True)
            last = r["handles"][-1]
            self.assertEqual((last["handle"], last["type"]), (28, None))
            self.assertIn("any of the kernel's types", last["note"])

    def test_entries_that_hold_other_data_are_not_listed(self):
        for new in (True, False):
            r = self.build(new=new, reused=True)
            self.check(r, [4, 8, 12, 16, 20, 24])
            self.assertIn("1 entries of this process's handle table do not "
                          "point into the kernel's memory", r["findings"][0])

    def test_table_with_no_handles_counted_is_not_read(self):
        r = self.build(new=False, count=0)
        self.assertEqual(r["handles"], [])
        self.assertIn("records no open handles", r["unavailable"])

    def test_table_not_on_a_page_boundary_is_not_read(self):
        r = self.build(unaligned=True)
        self.assertEqual(r["handles"], [])
        self.assertIn("not on a page boundary", r["unavailable"])

    def test_older_style_table(self):
        r = self.build(new=False)
        self.assertEqual(r["findings"], [])
        self.check(r, [4, 8, 12, 16, 20, 24])

    def test_two_level_table(self):
        r = self.build(levels=1)
        self.assertEqual(r["findings"], [])
        self.check(r, [4, 8, 12, 1028, 1032, 1036])

    def test_missing_table_page_is_reported(self):
        r = self.build(levels=1, missing_page=True)
        self.assertEqual([h["handle"] for h in r["handles"]], [4, 8, 12])
        self.assertTrue(any("not in the captured memory" in f
                            for f in r["findings"]))

    def test_table_page_named_twice_is_read_once(self):
        r = self.build(levels=1, repeat=True)
        self.check(r, [4, 8, 12, 1028, 1032, 1036])
        self.assertEqual(len(r["findings"]), 1)
        self.assertIn("2 entries of this process's handle table",
                      r["findings"][0])

    def test_handles_past_the_tables_end_are_not_read(self):
        r = self.build(limit=16)
        self.assertEqual([h["handle"] for h in r["handles"]], [4, 8, 12])

    def test_no_handle_table(self):
        p, kbase, _ = build.windows_like("x64")
        p.map(EP)
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        r = memhandle.process_handles(
            img, ident, handle_layout(ident["kernel"]),
            {"eprocess": "0x%X" % EP})
        self.assertEqual(r["handles"], [])
        self.assertIn("no handle table", r["unavailable"])


if __name__ == "__main__":
    unittest.main()
