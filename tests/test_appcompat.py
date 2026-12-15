"""Unit tests for engine.appcompat: ShimCache/AppCompatCache parsing and,
since issue #63, the "examined, not run" caveat that used to live only in
a help string shown before collection, never with the results themselves.
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import appcompat                                      # noqa: E402


def win10_shimcache(entries):
    """A minimal Windows-10-format AppCompatCache buffer: `entries` is a
    list of (path, modified_filetime)."""
    header = bytearray(appcompat.WIN10_HEADER)          # padding to the header size
    struct.pack_into("<I", header, 0, appcompat.WIN10_HEADER)
    body = bytearray()
    for path, modified in entries:
        path_b = path.encode("utf-16-le")
        cell = struct.pack("<H", len(path_b)) + path_b \
            + struct.pack("<QI", modified, 0)
        body += appcompat.ENTRY_WIN10 + struct.pack("<I", 0) \
            + struct.pack("<I", len(cell)) + cell
    return bytes(header) + bytes(body)


class ParseShimcache(unittest.TestCase):

    def test_windows10_entries_parsed(self):
        data = win10_shimcache([("C:\\Windows\\notepad.exe", 0)])
        got = appcompat.parse_shimcache(data)
        self.assertIn("Windows 10", got["format"])
        self.assertEqual([e["path"] for e in got["entries"]],
                         ["C:\\Windows\\notepad.exe"])
        # parse_shimcache() itself carries no caveat -- only the
        # shimcache_from_system() aggregate does (below), since an empty
        # or unparsed buffer should not carry one.
        self.assertEqual(got["findings"], [])

    def test_unrecognised_header_gives_a_finding_not_entries(self):
        got = appcompat.parse_shimcache(struct.pack("<I", 0x12345678) + b"\x00" * 8)
        self.assertEqual(got["entries"], [])
        self.assertTrue(got["findings"])

    def test_too_short_gives_nothing(self):
        got = appcompat.parse_shimcache(b"\x00\x00")
        self.assertEqual(got["entries"], [])
        self.assertEqual(got["findings"], [])


FT = 129000000000000000          # 2009-10-14T13:20:00Z
FT_ISO = "2009-10-14T13:20:00Z"


def table_cache(magic, start, paths, bits, flags=0):
    """A Vista (start 8) or 7 (start 0x80) cache: a table of fixed-size
    entries, then the path strings they point at."""
    vista = magic == appcompat.VISTA_MAGIC
    size = {(True, 32): 24, (True, 64): 32,
            (False, 32): 32, (False, 64): 48}[(vista, bits)]
    head = bytearray(start)
    struct.pack_into("<II", head, 0, magic, len(paths))
    strings = start + size * len(paths)
    table, blob = bytearray(), bytearray()
    for p in paths:
        raw = p.encode("utf-16-le")
        at = strings + len(blob)
        if bits == 32:
            e = struct.pack("<HHIQII", len(raw), len(raw) + 2, at, FT, flags, 0)
        else:
            e = struct.pack("<HHIQQII", len(raw), len(raw) + 2, 0, at, FT,
                            flags, 0)
        table += e.ljust(size, b"\x00")
        blob += raw + b"\x00\x00"
    return bytes(head) + bytes(table) + bytes(blob)


def win8_cache(sig, paths, flags=0):
    out = bytearray(appcompat.WIN7_HEADER)
    struct.pack_into("<I", out, 0, appcompat.WIN7_HEADER)
    for p in paths:
        raw = p.encode("utf-16-le")
        cell = (struct.pack("<H", len(raw)) + raw + struct.pack("<H", 0)
                + struct.pack("<II", flags, 0) + struct.pack("<QI", FT, 0))
        out += sig + struct.pack("<II", 0, len(cell)) + cell
    return bytes(out)


def xp_cache(paths):
    out = bytearray(appcompat.XP_HEADER)
    struct.pack_into("<III", out, 0, appcompat.XP_MAGIC, 96, len(paths))
    for i in range(len(paths)):
        # most recently used first: slot numbers in reverse
        struct.pack_into("<I", out, 16 + i * 4, len(paths) - 1 - i)
    for p in reversed(paths):
        slot = p.encode("utf-16-le").ljust(528, b"\x00")
        out += slot + struct.pack("<QQQ", FT, 1234, FT)
    return bytes(out)


class OlderWindows(unittest.TestCase):
    """Found against AppCompatCacheParser (December 2026): only Windows 10's
    layout was read. 7 and 8 were taken for one another and gave nothing or
    thousands of entries made of unrelated bytes; XP and Vista were not
    recognised."""

    PATHS = ["C:\\Windows\\a.exe", "C:\\Tools\\b.exe"]

    def check(self, data, fmt, x86=None):
        got = appcompat.parse_shimcache(data, x86)
        self.assertIn(fmt, got["format"])
        self.assertEqual([e["path"] for e in got["entries"]], self.PATHS)
        self.assertEqual([e["modified"] for e in got["entries"]],
                         [FT_ISO, FT_ISO])
        self.assertEqual([e["order"] for e in got["entries"]], [0, 1])
        return got

    def test_windows7_64_and_32_bit(self):
        for bits in (64, 32):
            got = self.check(table_cache(appcompat.WIN7_MAGIC, 0x80,
                                         self.PATHS, bits, flags=2),
                             "Windows 7", x86=bits == 32)
            self.assertEqual(got["bits"], bits)
            self.assertEqual([e["executed"] for e in got["entries"]],
                             [True, True])

    def test_windows7_layout_is_told_from_the_data(self):
        # the hint says 64-bit, but only the 32-bit layout makes sense
        got = self.check(table_cache(appcompat.WIN7_MAGIC, 0x80, self.PATHS,
                                     32), "Windows 7", x86=False)
        self.assertEqual(got["bits"], 32)

    def test_vista(self):
        for bits in (64, 32):
            got = self.check(table_cache(appcompat.VISTA_MAGIC, 8,
                                         self.PATHS, bits),
                             "Vista", x86=bits == 32)
            # on Vista the insert flags do not record execution
            self.assertEqual([e["executed"] for e in got["entries"]],
                             [None, None])

    def test_windows8_and_81(self):
        got = self.check(win8_cache(appcompat.ENTRY_WIN8, self.PATHS, 2),
                         "8.0")
        self.assertEqual([e["executed"] for e in got["entries"]],
                         [True, True])
        got = self.check(win8_cache(appcompat.ENTRY_WIN10, self.PATHS, 0),
                         "8.1")
        self.assertEqual([e["executed"] for e in got["entries"]],
                         [False, False])

    def test_windows_xp(self):
        got = self.check(xp_cache(self.PATHS), "XP")
        self.assertEqual(got["entries"][0]["updated"], FT_ISO)


class FakeHive:
    """The three Hive methods shimcache_from_system() calls."""

    def __init__(self, control_sets):
        # control_sets: {control_set_name: raw_appcompatcache_bytes}
        self.control_sets = control_sets

    def open_path(self, path):
        for cs, raw in self.control_sets.items():
            if path.startswith(cs + "\\"):
                return {"control_set": cs}
        return None

    def values(self, key, inline=True):
        return [{"name": "AppCompatCache", "offset": key["control_set"]}]

    def value_bytes(self, vk_offset):
        return self.control_sets[vk_offset]


class ShimcacheFromSystem(unittest.TestCase):

    def test_caveat_present_when_entries_found(self):
        raw = win10_shimcache([("C:\\Windows\\notepad.exe", 0)])
        hive = FakeHive({"ControlSet001": raw})
        out = appcompat.shimcache_from_system(hive)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["entries"])
        self.assertIn(appcompat.SHIMCACHE_CAVEAT, out[0]["findings"])

    def test_no_caveat_when_no_entries(self):
        raw = win10_shimcache([])
        hive = FakeHive({"ControlSet001": raw})
        out = appcompat.shimcache_from_system(hive)
        self.assertEqual(out[0]["entries"], [])
        self.assertNotIn(appcompat.SHIMCACHE_CAVEAT, out[0]["findings"])

    def test_no_caveat_added_to_an_unparsed_buffer(self):
        hive = FakeHive({"ControlSet001":
                        struct.pack("<I", 0x12345678) + b"\x00" * 8})
        out = appcompat.shimcache_from_system(hive)
        self.assertEqual(out[0]["entries"], [])
        self.assertNotIn(appcompat.SHIMCACHE_CAVEAT, out[0]["findings"])
        self.assertTrue(out[0]["findings"])   # still gets its own finding



def legacy_amcache():
    """A Windows 8 style Amcache.hve: Root\\File\\{volume}\\{file} with
    numbered values."""
    import imagebuild_registry as R
    from engine import registry
    b = R.HiveBuilder()

    def key(name, children=(), values=()):
        vals = [b.vk(n, ty, d) for n, ty, d in values]
        vlist = b.cell(struct.pack("<%dI" % len(vals), *vals)) if vals \
            else 0xFFFFFFFF
        klist = b.hashed_list(b"lf", [o for o in children]) if children \
            else 0xFFFFFFFF
        return b.nk(name, 0, subkeys=len(children), subkey_list=klist,
                    values=len(vals), value_list=vlist)

    sz = lambda t: (t + "\x00").encode("utf-16-le")       # noqa: E731
    f = key("1000015114", values=[
        ("6", 4, struct.pack("<I", 90112)),
        ("15", 1, sz("C:\\Windows\\a.exe")),
        ("17", 11, struct.pack("<Q", FT)),
        ("11", 11, struct.pack("<Q", FT)),
        ("f", 4, struct.pack("<I", 1262304000)),
        ("101", 1, sz("0000" + "ab" * 20)),
    ])
    vol = key("{a7f6108c-f8fd-11ea-80b5-806e6f6e6963}", [f])
    files = key("File", [vol])
    root = key("Root", [files])
    top = key("ROOT", [root])
    hbins = b.hbins()
    data = bytes(R.base_block(top, len(hbins))) + hbins
    return registry.open_hive(data, "Amcache.hve")


class LegacyAmcache(unittest.TestCase):
    """Found against AmcacheParser (December 2026): in the Windows 7 / 8
    layout value 6 (the file size) was shown as the version and value 17 (a
    FILETIME) as the size."""

    def test_size_version_and_times(self):
        got = appcompat.parse_amcache(legacy_amcache())
        self.assertEqual(got["layout"], "File (legacy)")
        f = got["files"][0]
        self.assertEqual(f["path"], "C:\\Windows\\a.exe")
        self.assertEqual(f["size"], 90112)
        self.assertIsNone(f["version"])
        self.assertEqual(f["file_modified"], FT_ISO)
        self.assertEqual(f["linked_at"], "2010-01-01T00:00:00Z")
        self.assertEqual(f["sha1"], "ab" * 20)

if __name__ == "__main__":
    unittest.main()
