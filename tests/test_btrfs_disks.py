"""Btrfs volumes over several devices: engine/fs/btrfsdisks.py and what
engine/fs/btrfs.py makes of them. Real ones are checked against Linux in
crosscheck_btrfs.py."""

import itertools
import os
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_btrfs as build                                  # noqa: E402
from engine import mdraid, raid, volume                           # noqa: E402
from engine.fs.ntfs import open_fs                                # noqa: E402

FILES = {"plain.bin": "plain", "inline.txt": "inline",
         "set-aside.bin": "aside", "zlib.bin": "zlib", "lzo.bin": "lzo",
         "zstd.bin": "zstd"}
# Profile: (devices, how many can be missing).
PROFILES = {0x10: (2, 1), 0x200: (3, 2), 0x40: (4, 1), 0x80: (3, 1),
            0x100: (4, 2)}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, disks):
        paths = []
        for i, data in enumerate(disks):
            paths.append(os.path.join(self.tmp, "%d.raw" % (i + 1)))
            with open(paths[-1], "wb") as fh:
                fh.write(data)
        return paths

    def join(self, paths):
        img = raid.RaidImage({"name": "v", "level": "btrfs", "members": [
            {"path": p} for p in paths]})
        self.addCleanup(img.close)
        layout = volume.scan(img)
        parts = [p for p in layout["partitions"]
                 if p["detected"] == "Btrfs" and not p.get("container")]
        self.assertEqual(len(parts), 1)
        return img, layout, parts[0]

    def mount(self, paths):
        img, layout, part = self.join(paths)
        return open_fs(volume.region(img, layout, part))

    def check(self, fs):
        root = {e["name"]: e for e in fs.listdir(None, "/")}
        for name, key in FILES.items():
            self.assertEqual(fs.read_file(root[name]), build.CONTENT[key],
                             name)
        return root


class Reading(Case):
    def test_every_profile(self):
        for kind, (count, spare) in PROFILES.items():
            paths = self.write(build.build(spread=(count, kind)))
            for n in range(count - spare, count + 1):
                for some in itertools.combinations(paths, n):
                    with self.subTest(kind=hex(kind), disks=some):
                        fs = self.mount(some)
                        self.check(fs)
                        self.assertEqual(fs.damaged, 0)

    def test_stripes_need_every_disk(self):
        paths = self.write(build.build(spread=(3, 8)))
        self.check(self.mount(paths))
        with self.assertRaisesRegex(ValueError, "2 of them are here"):
            for some in itertools.combinations(paths, 2):
                self.check(self.mount(some))

    def test_a_damaged_tree_block_is_worked_out_from_parity(self):
        disks = [bytearray(d) for d in build.build(spread=(4, 0x100))]
        at = build.META[3][0]
        disks[0][at:at + 65536] = bytes(65536)
        disks[1][at:at + 65536] = bytes(65536)
        self.check(self.mount(self.write(disks)))

    def test_damaged_content_is_read_from_a_copy_or_parity(self):
        want = build.CONTENT["plain"]
        for count, kind in ((2, 0x10), (3, 0x80), (4, 0x100)):
            whole = build.build(spread=(count, kind))
            places = [(i, at) for i, d in enumerate(whole)
                      for at in range(0, len(d), 4096)
                      if d[at:at + 4096] == want[:4096]]
            told = 0
            for i, at in places:
                disks = [bytearray(d) for d in whole]
                disks[i][at + 9] ^= 1
                with self.subTest(kind=hex(kind), disk=i):
                    fs = self.mount(self.write(disks))
                    self.check(fs)
                    self.assertEqual(fs.damaged, 0)
                    for text in fs.damage_texts():
                        self.assertIn("Another copy that does", text)
                        self.assertIn("/plain.bin from offset 0.", text)
                    told += len(fs.damage_texts())
            # The place that is read first: the others are not looked at.
            self.assertEqual(told, 1)

    def test_deleted_files(self):
        fs = self.mount(self.write(build.build(spread=(3, 0x80)))[1:])
        gone = [e for e in fs.listdir(None, "/") if e.get("deleted")]
        self.assertIn("gone.bin", [e["name"] for e in gone])
        for e in gone:
            if e["name"] == "gone.bin":
                self.assertEqual(fs.read_file(e), build.CONTENT["gone"])

    def test_the_log_is_replayed(self):
        paths = self.write(build.build(log="changes", spread=(3, 0x80)))
        img, layout, part = self.join(paths[:2])
        self.assertIn("replayed the log", part["note"])
        fs = open_fs(volume.region(img, layout, part))
        self.assertIn("fresh.txt", [e["name"] for e in fs.listdir(None, "/")])


class Places(Case):
    def test_places_in_the_image(self):
        for kind, (count, _) in list(PROFILES.items()) + [(8, (3, 0))]:
            img, layout, part = self.join(self.write(
                build.build(spread=(count, kind))))
            fs = open_fs(volume.region(img, layout, part))
            e = {x["name"]: x for x in fs.listdir(None, "/")}["plain.bin"]
            got = b"".join(
                bytes(r["length"]) if r["sparse"] else
                img.read_at(r["absolute"], r["used"])
                for r in volume.place_runs(layout, part["offset"],
                                           fs.stat(e)["runs"]))
            self.assertEqual(got[:len(build.CONTENT["plain"])],
                             build.CONTENT["plain"])

    def test_what_a_missing_disk_held_has_no_place(self):
        paths = self.write(build.build(spread=(3, 0x80)))
        said = []
        for some in itertools.combinations(paths, 2):
            fs = self.mount(some)
            e = {x["name"]: x for x in fs.listdir(None, "/")}["plain.bin"]
            said.append("worked out" in (fs.stat(e).get("note") or ""))
        self.assertEqual(sorted(said), [False, False, True])

    def test_data_and_its_parity_are_in_use(self):
        img, layout, part = self.join(self.write(
            build.build(spread=(3, 0x80))))
        fs = open_fs(volume.region(img, layout, part))
        used = fs.allocated_extents()
        a = build.DATA[3][0]
        size = build.SIZE
        # The extent of reused.bin is on the first disk, its parity on the
        # third.
        a += 0x2000
        for disk in (0, 2):
            self.assertTrue(any(x <= disk * size + a < y for x, y in used))


class Finding(Case):
    def test_read_from_the_disks(self):
        paths = self.write(build.build(spread=(3, 0x80)))
        got = mdraid.look(paths[::-1])
        self.assertEqual(got["notes"], [])
        (s,) = got["sets"]
        self.assertEqual(s["title"],
                         "Btrfs volume strata-btrfs, over 3 devices")
        self.assertEqual([m["path"] for m in s["definition"]["members"]],
                         paths)
        self.assertEqual(s["notes"], [])
        raid.clean_definition(s["definition"])
        (s,) = mdraid.look(paths[1:])["sets"]
        self.assertIn("1 of the volume's 3 devices", s["notes"][0])

    def test_two_images_of_a_volume_on_one_disk_are_not_joined(self):
        paths = self.write([build.build(), build.build()])
        self.assertEqual(mdraid.look(paths)["sets"], [])

    def test_a_disk_that_was_left_out(self):
        disks = [bytearray(d) for d in build.build(spread=(2, 0x10))]
        sb = disks[0][0x10000:0x11000]
        struct.pack_into("<Q", sb, 72, build.GEN - 5)
        old = build.Image()
        disks[0][0x10000:0x11000] = old.sum(sb)
        # What it has at a file's place is not what the volume holds now.
        a = build.DATA[3][0]
        disks[0][a:a + 0x80000] = b"\xEE" * 0x80000
        paths = self.write(disks)
        img, layout, part = self.join(paths)
        self.assertIn("out of date", part["note"])
        self.check(open_fs(volume.region(img, layout, part)))
        self.assertIn("out of date", mdraid.look(paths)["sets"][0]["notes"][0])

    def test_one_disk_alone_says_so(self):
        paths = self.write(build.build(spread=(3, 0x80)))
        img, layout, part = self.join(paths[:1])
        self.assertIn("spread over 3 devices", part["note"])

    def test_the_same_disk_twice(self):
        a, b = self.write(build.build(spread=(2, 0x10)))
        again = os.path.join(self.tmp, "again.raw")
        shutil.copy(a, again)
        img, layout, part = self.join([a, b, again])
        self.assertIn("another copy", part["note"])
        self.assertEqual(sum(1 for p in layout["partitions"]
                             if p.get("container")), 2)
        self.assertEqual([p["detected"] for p in layout["partitions"]],
                         ["Btrfs", None, None])


if __name__ == "__main__":
    unittest.main()
