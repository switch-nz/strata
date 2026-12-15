"""Jump list DestList streams (engine.jumplist). Found against JLECmd
(December 2026): Windows 7 and 8 lists (DestList version 1) were not read
at all, and on Windows 10 an entry carrying a property store threw every
later entry out of line."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import jumplist                                       # noqa: E402

FT = 130970000000000000


def entry(version, number, path, host=b"win7x64", pinned=False, uses=3,
          store=b""):
    fixed = bytearray(jumplist.PATH_AT_V1 if version == 1
                      else jumplist.PATH_AT)
    fixed[0x48:0x48 + len(host)] = host
    struct.pack_into("<I", fixed, 0x58, number)
    struct.pack_into("<Q", fixed, 0x64, FT)
    struct.pack_into("<i", fixed, 0x6C, 0 if pinned else -1)
    if version > 1:
        struct.pack_into("<I", fixed, 0x74, uses)
    raw = path.encode("utf-16-le")
    out = bytes(fixed) + struct.pack("<H", len(path)) + raw
    if version > 1:
        out += struct.pack("<I", len(store)) + store
    return out


def destlist(version, entries, declared=None):
    head = struct.pack("<IIIfII", version,
                       len(entries) if declared is None else declared, 0, 0,
                       len(entries), 0).ljust(jumplist.HEADER, b"\x00")
    return head + b"".join(entries)


class DestList(unittest.TestCase):

    def test_windows7_entries_are_read(self):
        blob = destlist(1, [entry(1, 2, "C:\\a.txt", pinned=True),
                            entry(1, 1, "C:\\b.txt")])
        rows, meta = jumplist.parse_destlist(blob)
        self.assertEqual([(r["entry"], r["path"], r["pinned"]) for r in rows],
                         [(2, "C:\\a.txt", True), (1, "C:\\b.txt", False)])
        self.assertEqual(rows[0]["hostname"], "win7x64")
        self.assertIsNone(rows[0]["access_count"])   # version 1 has none
        self.assertEqual(meta["findings"], [])

    def test_windows7_stops_at_the_declared_count(self):
        blob = destlist(1, [entry(1, 2, "C:\\a.txt"),
                            entry(1, 1, "C:\\old.txt")], declared=1)
        rows, _meta = jumplist.parse_destlist(blob)
        self.assertEqual([r["path"] for r in rows], ["C:\\a.txt"])

    def test_a_property_store_is_stepped_over(self):
        blob = destlist(4, [entry(4, 2, "C:\\a.txt", uses=7,
                                  store=b"\x01" * 40),
                            entry(4, 1, "C:\\b.txt")])
        rows, meta = jumplist.parse_destlist(blob)
        self.assertEqual([r["path"] for r in rows], ["C:\\a.txt", "C:\\b.txt"])
        self.assertEqual(rows[0]["access_count"], 7)
        self.assertEqual(meta["findings"], [])


if __name__ == "__main__":
    unittest.main()
