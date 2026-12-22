"""Registry hives in memory (engine/memreg.py) on Windows-like memory built
entry by entry: the kernel's hive list, names, base block, the cell map in
both of its forms (block address, and bin address plus offset), a hive
page that was not captured, and an object on the list that is not a
hive."""

import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, memproc, memreg, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402
from test_memmod import mod_layout  # noqa: E402

HIVES_RVA = 0x5A00
AREA = 0xFFFF800000800000     # hive objects, one per 0x1000
MAPS = 0xFFFF800000900000     # directories and tables
BINS = 0xFFFF800000A00000     # the hives' 4 KB blocks
STRS = 0xFFFF800000B00000     # names


def hive_layout(kernel, bin_style=False):
    layout = mod_layout(kernel)
    f = lambda off, size, typ="pointer": {  # noqa: E731
        "offset": off, "size": size, "type": typ}
    layout["symbols"]["CmpHiveListHead"] = HIVES_RVA
    entry = {"PermanentBinAddress": f(0x8, 8), "BlockOffset": f(0x10, 4)} \
        if bin_style else {"BlockAddress": f(0, 8)}
    layout["types"].update({
        "_CMHIVE": {"size": 0x600, "fields": {
            "Hive": f(0, 0x200, "_HHIVE"),
            "HiveList": f(0x300, 16, "_LIST_ENTRY"),
            "FileFullPath": f(0x320, 16, "_UNICODE_STRING"),
            "FileUserName": f(0x330, 16, "_UNICODE_STRING"),
            "HiveRootPath": f(0x340, 16, "_UNICODE_STRING")}},
        "_HHIVE": {"size": 0x200, "fields": {
            "Signature": f(0, 4, "unsigned long"),
            "BaseBlock": f(0x10, 8),
            "Storage": f(0x100, 0x80, "array[2] of _DUAL")}},
        "_DUAL": {"size": 0x40, "fields": {
            "Length": f(0, 4, "unsigned long"), "Map": f(8, 8)}},
        "_HMAP_DIRECTORY": {"size": 0x2000, "fields": {
            "Directory": f(0, 0x2000, "array[1024] of pointer")}},
        "_HMAP_TABLE": {"size": 0x4000, "fields": {
            "Table": f(0, 0x4000, "array[512] of _HMAP_ENTRY")}},
        "_HMAP_ENTRY": {"size": 0x20, "fields": entry},
        "_HBASE_BLOCK": {"size": 0x1000, "fields": {
            "Signature": f(0, 4, "unsigned long"),
            "Sequence1": f(4, 4, "unsigned long"),
            "Sequence2": f(8, 4, "unsigned long"),
            "TimeStamp": f(0xC, 8, "_LARGE_INTEGER"),
            "Length": f(0x28, 4, "unsigned long"),
            "FileName": f(0x30, 64, "array[32] of wchar")}},
    })
    return layout


def ustr(p, at, text, where):
    data = text.encode("utf-16-le")
    p.write_virtual(where, data)
    p.write_virtual(at, struct.pack("<HHIQ", len(data), len(data), 0,
                                    where))


class Hives(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, bin_style=False, length=0x3000, far=False):
        p, kbase, _ = build.windows_like("x64")
        for i in range(4):
            p.map(AREA + i * 0x1000)
        for i in range(8):
            p.map(MAPS + i * 0x1000)
        for i in range(6):
            p.map(BINS + i * 0x1000)
        p.map(STRS)
        head = kbase + HIVES_RVA
        hives = [AREA + i * 0x1000 for i in range(3)]
        links = [head] + [h + 0x300 for h in hives]
        for n, at in enumerate(links):
            p.write_virtual(at, struct.pack(
                "<QQ", links[(n + 1) % len(links)], links[n - 1]))
        # Hive 0: a file-backed hive of three 4 KB blocks, the middle one
        # not captured; its base block in memory.
        h = hives[0]
        p.write_virtual(h, struct.pack("<I", memreg.HIVE_SIGNATURE))
        ustr(p, h + 0x320, "\\REGISTRY\\MACHINE\\SYSTEM", STRS)
        bb = BINS + 0x4000
        p.write_virtual(h + 0x10, struct.pack("<Q", bb))
        p.write_virtual(bb, b"regf" + struct.pack("<IIQ", 5, 5,
                                                  0x01D2D2E5F0000000))
        p.write_virtual(bb + 0x28, struct.pack("<I", 0x3000))
        p.write_virtual(bb + 0x30, "SYSTEM".encode("utf-16-le"))
        dual = h + 0x100
        directory, table = MAPS, MAPS + 0x2000
        p.write_virtual(dual, struct.pack("<IIQ", length, 0, directory))
        p.write_virtual(directory, struct.pack("<Q", table))
        if far:         # the last table of the map: 2 GiB into the hive
            p.write_virtual(directory + 0x1FF8, struct.pack("<Q", table))
        blocks = [BINS, 0xFFFF800000F00000, BINS + 0x1000]
        for i, at in enumerate(blocks):
            if bin_style:
                # The bin's address (low bits are flags) plus the offset
                # of this block within the bin.
                p.write_virtual(table + i * 0x20 + 8, struct.pack(
                    "<QI", (at & ~0xFFF) | 0x3, 0))
            else:
                p.write_virtual(table + i * 0x20, struct.pack("<Q", at))
        p.write_virtual(BINS, b"hbin" + bytes(0xFFC))
        p.write_virtual(BINS + 0x1000, b"B" * 0x1000)
        # Hive 1: named only by its user path, nothing stable.
        h = hives[1]
        p.write_virtual(h, struct.pack("<I", memreg.HIVE_SIGNATURE))
        ustr(p, h + 0x330, "\\??\\C:\\Users\\a\\ntuser.dat", STRS + 0x100)
        # Hive 2: on the list but not a hive.
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        self.img = img
        self.ident = memvirt.identify(img)
        self.layout = hive_layout(self.ident["kernel"], bin_style)
        return memreg.hive_list(img, self.ident, self.layout)

    def test_hive_list(self):
        for bin_style in (False, True):
            r = self.build(bin_style)
            hs = r["hives"]
            self.assertEqual([h["name"] for h in hs],
                             ["\\REGISTRY\\MACHINE\\SYSTEM",
                              "\\??\\C:\\Users\\a\\ntuser.dat", None])
            self.assertEqual([h["signature_ok"] for h in hs],
                             [True, True, False])
            self.assertTrue(any("does not carry the hive signature" in f
                                for f in r["findings"]))
            h = hs[0]
            self.assertEqual(h["stable_size"], 0x3000)
            self.assertEqual((h["pages_present"], h["pages_total"]), (2, 3))
            bb = h["base_block"]
            self.assertTrue(bb["signature_ok"])
            self.assertEqual(bb["file_name"], "SYSTEM")
            self.assertEqual((bb["seq1"], bb["seq2"]), (5, 5))
            self.assertTrue(bb["written"].startswith("2017-"))

    def test_read_hive_leaves_missing_pages_as_zeros(self):
        for bin_style in (False, True):
            r = self.build(bin_style)
            out = memreg.read_hive(self.img, self.ident, self.layout,
                                   r["hives"][0]["cmhive"])
            data = out["data"]
            self.assertEqual(len(data), 0x4000)
            self.assertEqual(data[:4], b"regf")
            self.assertEqual(data[0x1000:0x1004], b"hbin")
            self.assertEqual(data[0x2000:0x3000], bytes(0x1000))
            self.assertEqual(data[0x3000:0x4000], b"B" * 0x1000)
            self.assertEqual(out["missing"], [0x1000])
            self.assertTrue(out["base_block_from_memory"])

    def test_damaged_length_does_not_size_the_hive(self):
        r = self.build(length=0x7FFFF000)
        out = memreg.read_hive(self.img, self.ident, self.layout,
                               r["hives"][0]["cmhive"])
        self.assertEqual(len(out["data"]), 0x4000)
        self.assertEqual(len(out["missing"]), 0x7FFFF - 2)

    def test_hive_of_almost_nothing_but_gaps_is_refused(self):
        r = self.build(length=0x7FFFF000, far=True)
        with self.assertRaises(memproc.ProcessListError) as cm:
            memreg.read_hive(self.img, self.ident, self.layout,
                             r["hives"][0]["cmhive"])
        self.assertIn("only 4 of its", str(cm.exception))

    def test_not_a_hive_is_refused(self):
        r = self.build()
        with self.assertRaises(Exception):
            memreg.read_hive(self.img, self.ident, self.layout,
                             r["hives"][2]["cmhive"])


if __name__ == "__main__":
    unittest.main()


def nk(name, subkeys=0, slist=0xFFFFFFFF, vsubkeys=0, vlist=0xFFFFFFFF,
       values=0, vals=0xFFFFFFFF):
    """A key node cell (size word included)."""
    body = bytearray(76)
    body[:2] = b"nk"
    struct.pack_into("<H", body, 2, 0x20)             # compressed name
    struct.pack_into("<Q", body, 4, 0x01D2D2E5F0000000)
    struct.pack_into("<IIII", body, 20, subkeys, vsubkeys, slist, vlist)
    struct.pack_into("<II", body, 36, values, vals)
    struct.pack_into("<H", body, 72, len(name))
    body += name.encode("latin-1")
    cell = bytes(body)
    size = (len(cell) + 4 + 7) & ~7
    return struct.pack("<i", -size) + cell.ljust(size - 4, b"\0")


def li(*offsets):
    cell = b"li" + struct.pack("<H", len(offsets)) + b"".join(
        struct.pack("<I", o) for o in offsets)
    size = (len(cell) + 4 + 7) & ~7
    return struct.pack("<i", -size) + cell.ljust(size - 4, b"\0")


def vk(name, data_off, size):
    cell = b"vk" + struct.pack("<HIIIHH", len(name), size, data_off, 1, 1,
                               0) + name.encode("latin-1")
    sz = (len(cell) + 4 + 7) & ~7
    return struct.pack("<i", -sz) + cell.ljust(sz - 4, b"\0")


class HiveFromMemory(unittest.TestCase):
    """engine/registry.Hive over a hive read from memory: no base block
    (root key given), a page not captured, and volatile keys."""

    def build(self):
        from engine import registry
        bins = bytearray(0x3000)
        # Page 0: root (stable subkeys at 0x100, volatile list at
        # 0x80000000), the stable subkey list, key A, and a value list.
        root = nk("ROOT", subkeys=2, slist=0x100, vsubkeys=1,
                  vlist=0x80000000, values=2, vals=0x300)
        bins[0x20:0x20 + len(root)] = root
        lst = li(0x200, 0x1020)           # A here, B on the missing page
        bins[0x100:0x100 + len(lst)] = lst
        a = nk("A")
        bins[0x200:0x200 + len(a)] = a
        vals = li(0x400, 0x500)[4:]       # a value list is offsets only
        bins[0x300:0x300 + 4 + len(vals)] = struct.pack(
            "<i", -16) + vals[4:12]
        v1 = vk("Here", 0x600, 6)
        bins[0x400:0x400 + len(v1)] = v1
        v2 = vk("Gone", 0x2020, 6)        # its data on the missing page
        bins[0x500:0x500 + len(v2)] = v2
        bins[0x600:0x60C] = struct.pack("<i", -16) + "hi\0".encode(
            "utf-16-le") + b"\0\0"
        b = nk("B")
        bins[0x1020:0x1020 + len(b)] = b
        bins[0x2020:0x2030] = struct.pack("<i", -16) + b"x" * 12
        vol = bytearray(0x1000)
        vl = li(0x80000100)
        vol[0:len(vl)] = vl
        cur = nk("CurrentControlSet")
        vol[0x100:0x100 + len(cur)] = cur
        data = bytes(0x1000) + bytes(bins)          # no base block
        return registry.Hive(data, "mem", root_offset=0x20,
                             missing=[0x1000, 0x2000], volatile=bytes(vol))

    def test_read_without_base_block_with_missing_and_volatile(self):
        h = self.build()
        self.assertTrue(h.valid)
        self.assertTrue(any("base block" in f for f in h.findings))
        root = h.root()
        self.assertEqual(root["name"], "ROOT")
        subs = h.subkeys(root)
        self.assertEqual([(k["name"], k["volatile"]) for k in subs],
                         [("A", False), ("CurrentControlSet", True)])
        vals = {v["name"]: v for v in h.values(root)}
        self.assertEqual(vals["Here"]["value"], "hi")
        self.assertIsNone(vals["Gone"]["value"])
        self.assertTrue(vals["Gone"]["unread"])
        self.assertEqual(h.info()["version"], "?")

    def test_file_hive_without_volatile_storage_ignores_volatile_lists(self):
        from engine import registry
        h = self.build()
        plain = registry.Hive(h.data, "file", root_offset=0x20)
        self.assertEqual([k["name"] for k in plain.subkeys(plain.root())],
                         ["A", "B"])


class RootByFlag(unittest.TestCase):
    """memreg.root_keys: the hive's root key found by its KEY_HIVE_ENTRY
    flag when neither the base block nor the kernel gives it."""

    def bins(self, root_flag=0x24, second=False):
        page = bytearray(0x1000)
        page[:4] = b"hbin"
        struct.pack_into("<II", page, 4, 0, 0x1000)
        root = bytearray(nk("ROOT"))
        struct.pack_into("<H", root, 6, root_flag)
        page[0x20:0x20 + len(root)] = root
        at = 0x20 + len(root)
        child = bytearray(nk("A"))
        if second:
            struct.pack_into("<H", child, 6, 0x24)
        page[at:at + len(child)] = child
        at += len(child)
        struct.pack_into("<i", page, at, 0x1000 - at)      # free rest
        return bytes(0x1000) + bytes(page), at

    def test_one_flagged_key_is_the_root(self):
        data, _ = self.bins()
        self.assertEqual(memreg.root_keys(data), [0x20])

    def test_none_or_two_flagged_give_no_single_root(self):
        data, _ = self.bins(root_flag=0x20)
        self.assertEqual(memreg.root_keys(data), [])
        data, _ = self.bins(second=True)
        self.assertEqual(len(memreg.root_keys(data)), 2)

    def test_missing_page_is_skipped(self):
        data, _ = self.bins()
        self.assertEqual(memreg.root_keys(data, missing=[0]), [])
