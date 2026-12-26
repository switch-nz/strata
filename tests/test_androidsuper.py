"""The logical partitions of an Android "super" partition
(engine/androidsuper.py), on built ones."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_hfsplus as hb                               # noqa: E402
import imagebuild_super as sb                                 # noqa: E402
from engine import androidsuper, volume                       # noqa: E402
from engine.fs import ntfs                                    # noqa: E402
from test_hfsplus_fragmented import Mem                       # noqa: E402

A = hb.build([hb.File("in a.txt", b"the first")], name="A")
B = hb.build([hb.File("in b.txt", b"the other")], name="B")
NA, NB = len(A) // 512, len(B) // 512
HALF = NB // 2 // 8 * 8
AT_A, AT_B2 = sb.FIRST, sb.FIRST + NA + 64
AT_B1 = AT_B2 + NB - HALF + 64
END = AT_B1 + HALF + 400
CONTENT = {AT_A: A, AT_B1: B[:HALF * 512], AT_B2: B[HALF * 512:]}
SYSTEM = ("system_a", 1, [(NA, AT_A, 0)])
VENDOR = ("vendor_a", 1, [(HALF, AT_B1, 0), (NB - HALF, AT_B2, 0)])
EMPTY = ("system_b", 1, [])


def scan(data):
    src = Mem(bytes(data))
    return src, volume.scan(src)


def listed(layout):
    return {p["slot"]: p for p in layout["partitions"] if p.get("android")
            and p["allocated"]}


def names(src, layout, part):
    fs = ntfs.open_fs(volume.region(src, layout, part))
    return [e["name"] for e in fs.listdir()]


class Super(unittest.TestCase):

    def build(self, slots, contents=None, **how):
        return sb.build(slots, CONTENT if contents is None else contents,
                        END, **how)

    def test_its_partitions_are_listed_and_open(self):
        for minor in (0, 1, 2):
            src, got = scan(self.build([[SYSTEM, VENDOR, EMPTY]] * 2,
                                       minor=minor))
            home = got["partitions"][0]
            self.assertEqual(home["detected"], "Android super")
            self.assertTrue(home["container"])
            rows = listed(got)
            self.assertEqual(sorted(rows), ["system_a", "vendor_a"])
            self.assertEqual(names(src, got, rows["system_a"]), ["in a.txt"])
            self.assertEqual(names(src, got, rows["vendor_a"]), ["in b.txt"])
            self.assertEqual(rows["system_a"]["offset"], AT_A * 512)
            self.assertEqual(rows["system_a"]["label"], "A")
            self.assertIsNone(rows["system_a"]["note"])
            self.assertIn("in 2 pieces", rows["vendor_a"]["note"])
            self.assertEqual(volume.region(
                src, got, rows["vendor_a"]).read_at(0, len(B)), B)

    def test_a_place_in_the_second_piece(self):
        src, got = scan(self.build([[SYSTEM, VENDOR]]))
        at = listed(got)["vendor_a"]["offset"]
        self.assertEqual(volume.place(got, at, 5), AT_B1 * 512 + 5)
        self.assertEqual(volume.place(got, at, HALF * 512 + 5),
                         AT_B2 * 512 + 5)

    def test_space_in_no_partition(self):
        _src, got = scan(self.build([[SYSTEM, VENDOR]]))
        gaps = [(p["offset"], p["size"]) for p in got["partitions"]
                if not p["allocated"]]
        records = 4096 * 3 + 2 * sb.MOST
        self.assertEqual(gaps, [
            (records, AT_A * 512 - records), ((AT_A + NA) * 512, 64 * 512),
            ((AT_B1 - 64) * 512, 64 * 512), ((AT_B1 + HALF) * 512, 400 * 512)])

    def test_slots_that_say_different_things(self):
        """The later slot has another partition where the first has one."""
        later = [("system_b", 1, [(NA + 8, AT_A, 0)]),
                 ("vendor_b", 1, VENDOR[2])]
        src, got = scan(self.build([[SYSTEM, VENDOR], later]))
        rows = listed(got)
        self.assertEqual(sorted(rows), ["system_a", "system_b", "vendor_a"])
        self.assertIn("it is called vendor_b", rows["vendor_a"]["note"])
        b = rows["system_b"]
        self.assertIn("slot B", b["note"])
        self.assertIn("starts at 0x%X" % (AT_A * 512), b["note"])
        self.assertNotEqual(b["offset"], AT_A * 512)
        self.assertEqual(names(src, got, b), ["in a.txt"])
        self.assertEqual(volume.place(got, b["offset"], 7), AT_A * 512 + 7)

    def test_names_that_take_the_slot(self):
        _src, got = scan(self.build([[("system", 3, SYSTEM[2])]] * 2))
        rows = listed(got)
        self.assertEqual(sorted(rows), ["system_a"])
        self.assertIn("called system_b", rows["system_a"]["note"])

    def test_being_updated_switched_off_or_nothing_known(self):
        _src, got = scan(self.build(
            [[("system_a", 4, SYSTEM[2]), ("off", 8, VENDOR[2]),
              ("odd", 0, [(8, END - 100, 0)]),
              ("erofs", 0, [(8, END - 80, 0)])]],
            {END - 78: b"\xE2\xE1\xF5\xE0", AT_A: A}))
        rows = listed(got)
        self.assertIn("was updating it", rows["system_a"]["note"])
        self.assertIn("switched off", rows["off"]["note"])
        self.assertIn("No filesystem", rows["odd"]["note"])
        self.assertIn("EROFS", rows["erofs"]["note"])

    def test_zeros(self):
        src, got = scan(self.build([[
            ("z", 0, [(8, None, 0), (NA, AT_A, 0)]),
            ("only", 0, [(8, None, 0)])]]))
        rows = listed(got)
        self.assertEqual(sorted(rows), ["z"])
        self.assertEqual(volume.region(src, got, rows["z"]).read_at(
            0, 4096 + len(A)), bytes(4096) + A)

    def test_a_part_on_another_partition(self):
        """As on phones that got a super partition with an update."""
        devices = (("system", 1), ("vendor", 1))
        rows = [("system_a", 1, [(NA, AT_A, 0)]),
                ("vendor_a", 1, [(HALF, AT_B1, 0), (8, 64, 1)])]
        src, got = scan(self.build([rows], devices=devices))
        self.assertEqual(sorted(listed(got)), ["system_a"])
        self.assertIn("vendor_a (slot A) is not listed: a part of it is in "
                      "the partition vendor_a, which is not here",
                      got["partitions"][0]["note"])
        # With it in the partition table beside this one.
        data = self.build([rows], devices=devices) + bytes(64 * 512) \
            + b"\x11" * 4096
        layout = volume.Layout({"partitions": [
            {"slot": "1", "scheme": "GPT", "name": "system_a", "offset": 0,
             "size": END * 512, "allocated": True},
            {"slot": "2", "scheme": "GPT", "name": "vendor_a",
             "offset": END * 512, "size": 64 * 512 + 4096,
             "allocated": True}]})
        src = Mem(bytes(data))
        volume.open_super(src, layout)
        part = listed(layout)["vendor_a"]
        self.assertEqual(volume.region(src, layout, part).read_at(
            HALF * 512, 9999), b"\x11" * 4096)


class Damaged(unittest.TestCase):

    def test_the_first_copies(self):
        data = sb.build([[SYSTEM]] * 2, CONTENT, END)
        data[4096 + 20] ^= 1                # the geometry
        data[4096 * 3 + 300] ^= 1           # slot A, in its tables
        _src, got = scan(data)
        self.assertEqual(sorted(listed(got)), ["system_a"])
        self.assertIn("slot A cannot be used: its tables are damaged. The "
                      "second copy is read", got["partitions"][0]["note"])

    def test_all_of_them(self):
        data = sb.build([[SYSTEM]], CONTENT, END)
        for copy in (0, 1):
            data[4096 * 3 + sb.MOST * copy + 8] ^= 1
        _src, got = scan(data)
        self.assertEqual(listed(got), {})
        p = got["partitions"][0]
        self.assertEqual(p["detected"], "Android super")
        self.assertIn("cannot be used", p["note"])

    def test_past_the_end(self):
        data = sb.build([[SYSTEM, ("far", 0, [(8, END + 5, 0)])]], CONTENT,
                        END)
        _src, got = scan(data)
        self.assertEqual(sorted(listed(got)), ["system_a"])
        self.assertIn("far (slot A) is not listed",
                      got["partitions"][0]["note"])

    def test_noise(self):
        rng = random.Random(3)
        whole = sb.build([[SYSTEM, VENDOR]] * 2, CONTENT, END)
        for _ in range(300):
            data = bytearray(whole)
            for _ in range(rng.randrange(1, 6)):
                data[rng.randrange(4096, 4096 * 7)] = rng.randrange(256)
            androidsuper.read(Mem(bytes(data)), 0)

    def test_none(self):
        self.assertIsNone(androidsuper.read(Mem(bytes(20000)), 0))
        self.assertIsNone(androidsuper.read(Mem(b""), 0))


if __name__ == "__main__":
    unittest.main()
