"""Linux md superblocks: what a disk says of the RAID set it is from, and the
definition of the set that follows."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                             # noqa: E402
import imagebuild_lvm                                              # noqa: E402
import imagebuild_md as b                                          # noqa: E402
import imagebuild_raid                                             # noqa: E402
import test_raid_exhibit                                           # noqa: E402
from engine import mdraid, raid, volume                            # noqa: E402
from engine.fs import ntfs                                         # noqa: E402
from test_lvm import Mem                                           # noqa: E402

C = b.CHUNK


def look(**blobs):
    return mdraid.look(sorted(blobs), lambda p: Mem(
        blobs[os.path.basename(p)]))


def opened(blobs, definition):
    return raid.RaidImage(definition, lambda p: Mem(
        blobs[os.path.basename(p)]))


def content(n):
    return b"".join(b"%07d|" % i for i in range(n * C // 8))


class Superblocks(unittest.TestCase):

    def test_each_version_is_found_where_it_is_kept(self):
        for minor in (0, 1, 2):
            m = mdraid.superblock(Mem(b.member(content(4), 1, 2,
                                               minor=minor, roles=[1])))
            self.assertEqual((m.version, m.level, m.devices, m.role,
                              m.events, m.name),
                             ("1.%d" % minor, 1, 2, 1, 9, "nas:data"))
            self.assertEqual((m.offset, m.length),
                             (b.DATA if minor else 0, 4 * C))
        for order in "<>":
            m = mdraid.superblock(Mem(b.member_090(content(16), 2, 3,
                                                   order=order)))
            self.assertEqual(
                (m.version, m.level, m.role, m.events, m.layout, m.uuid),
                ("0.90", 5, 2, 9, "left-symmetric",
                 "00000001000000020000000300000004"))

    def test_a_damaged_or_moved_one_is_not_believed(self):
        good = b.member(content(4), 0, 2)
        for at in (4096 + 72, 4096 + 216, 4096 + 256):
            bad = bytearray(good)
            bad[at] ^= 1
            self.assertIsNone(mdraid.superblock(Mem(bad)))
        # One of another version's place, as a copy of a disk can leave.
        moved = bytearray(good)
        moved[:4096] = moved[4096:8192]
        moved[4096:8192] = bytes(4096)
        self.assertIsNone(mdraid.superblock(Mem(moved)))
        self.assertIsNone(mdraid.superblock(Mem(b"")))


class Sets(unittest.TestCase):

    def one(self, **blobs):
        got = look(**blobs)
        self.assertEqual(len(got["sets"]), 1, got)
        return got["sets"][0]

    def test_a_raid_5_from_disks_in_no_order(self):
        data = content(12)
        for number, layout in enumerate(mdraid.BY_NUMBER):
            parts = imagebuild_raid.split(data, 5, 4, C, layout)
            blobs = {"dabc"[i]: b.member(p, i, 4, 5, layout=number)
                     for i, p in enumerate(parts)}
            s = self.one(**blobs)
            self.assertEqual(s["notes"], [])
            d = s["definition"]
            self.assertEqual([m["path"] for m in d["members"]],
                             ["d", "a", "b", "c"])
            r = opened(blobs, d)
            self.assertEqual(r.read_at(0, r.size), data)
            del blobs["b"]
            s = self.one(**blobs)
            self.assertIn("Member 3 of the set is not among", s["notes"][0])
            r = opened(blobs, s["definition"])
            self.assertEqual(r.read_at(0, r.size), data)
            del blobs["c"]
            s = self.one(**blobs)
            self.assertIsNone(s["definition"])
            self.assertIn("cannot be read without them", s["notes"][-1])

    def test_a_disk_that_left_a_mirror_earlier_is_not_used(self):
        old, new = content(4), content(4)[::-1]
        blobs = {"a": b.member(old, 0, 2, events=5),
                 "b": b.member(new, 1, 2, events=9)}
        s = self.one(**blobs)
        self.assertIn("a (at 0x0) is out of date", s["notes"][0])
        self.assertEqual(s["definition"]["members"][0]["path"], None)
        r = opened(blobs, s["definition"])
        self.assertEqual(r.read_at(0, r.size), new)
        # One event apart is how a set that lost power looks.
        blobs["a"] = b.member(old, 0, 2, events=8)
        self.assertEqual(self.one(**blobs)["notes"], [])

    def test_disks_that_hold_none_of_the_data(self):
        blobs = {"a": b.member(content(4), 0, 2),
                 "b": b.member(content(4), 0xFFFF, 2),
                 "c": b.member(content(4), 1, 2, features=2, recovered=C)}
        notes = " ".join(self.one(**blobs)["notes"])
        self.assertIn("b (at 0x0) is a spare disk", notes)
        self.assertIn("c (at 0x0) was still being rebuilt", notes)

    def test_sets_that_are_not_read(self):
        s = self.one(a=b.member(content(4), 0, 4, -4))
        self.assertEqual((s["definition"], s["notes"]), (
            None, ["Strata does not put together multipath sets."]))
        s = self.one(a=b.member(content(4), 0, 3, 5, features=4))
        self.assertIsNone(s["definition"])
        self.assertIn("another shape", s["notes"][0])

    def test_raid_4(self):
        data = content(12)
        parts = imagebuild_raid.split(data, 5, 4, C, "parity-last")
        blobs = {"dabc"[i]: b.member(p, i, 4, 4)
                 for i, p in enumerate(parts)}
        s = self.one(**blobs)
        self.assertEqual((s["notes"], s["definition"]["level"]), ([], 4))
        for gone in (None, "a", "c"):
            blobs.pop(gone, None)
            d = self.one(**blobs)["definition"]
            if gone == "c":
                self.assertIsNone(d)
                continue
            r = opened(blobs, d)
            self.assertEqual(r.read_at(0, r.size), data)
            r.check_consistency()
            self.assertEqual(r.consistency["kind"], None if gone else "parity")

    def test_a_linear_set(self):
        data = content(12)
        parts = [data[:2 * C], data[2 * C:7 * C], data[7 * C:]]
        blobs = {"cab"[i]: b.member(p, i, 3, -1)
                 for i, p in enumerate(parts)}
        s = self.one(**blobs)
        self.assertEqual(s["notes"], [])
        r = opened(blobs, s["definition"])
        self.assertEqual(r.read_at(0, r.size + 9), data)
        self.assertEqual(r.read_at(2 * C - 5, 10), data[2 * C - 5:2 * C + 5])
        self.assertIn("one after another", r.info()["format"])
        r.check_consistency()
        del blobs["a"]
        self.assertIsNone(self.one(**blobs)["definition"])

    def test_a_set_of_sets(self):
        data = content(48)
        halves = [b.member(p, i, 2, 0, uuid=b"outer".ljust(16))
                  for i, p in enumerate(imagebuild_raid.split(data, 0, 2, C))]
        blobs = {}
        for i, half in enumerate(halves):
            half += bytes(-len(half) % C)
            for k in range(2):
                blobs["abcd"[i * 2 + k]] = b.member(
                    half, k, 2, 1, uuid=(b"inner%d" % i).ljust(16))
        del blobs["b"]
        got = look(**blobs)
        self.assertEqual(len(got["sets"]), 3, got)
        d = got["sets"][2]["definition"]
        self.assertEqual([m["set"]["level"] for m in d["members"]], [1, 1])
        r = opened(blobs, d)
        self.assertEqual(r.read_at(0, len(data)), data)
        self.assertIn("RAID 1", r.info()["acquisition"]["member 1"])

    def test_a_member_no_partition_covers(self):
        fs = content(64)
        one = b.member(fs, 0, 2)
        disk = bytes(1 << 20) + one + bytes(3 << 20)
        got = look(a=disk)["sets"]
        self.assertEqual([m["offset"] for m in got[0]["members"]], [1 << 20])
        rows = volume.scan(Mem(disk))["partitions"]
        lost = [p for p in rows if p.get("lost")]
        self.assertEqual([p["detected"] for p in lost], ["Linux RAID"])
        self.assertIn("Member 1 of a Linux RAID 1", lost[0]["note"])
        self.assertIn((1 << 20) + b.DATA,
                      [p["offset"] for p in rows if p.get("md")])

    def test_raid_6_and_10_from_the_disks(self):
        data = content(24)
        for level, number, layout in ((6, 1, "right-asymmetric"),
                                      (10, 0x102, "near=2"),
                                      (10, 0x201, "far=2"),
                                      (10, 0x10201, "offset=2")):
            parts = imagebuild_raid.split(data, level, 4, C, layout)
            blobs = {"dabc"[i]: b.member(p, i, 4, level, layout=number)
                     for i, p in enumerate(parts)}
            del blobs["a"]
            s = self.one(**blobs)
            self.assertEqual(s["definition"]["layout"], layout)
            r = opened(blobs, s["definition"])
            self.assertEqual(r.read_at(0, r.size), data)
        # Both disks that had the copies.
        del blobs["d"]
        s = self.one(**blobs)
        self.assertIsNone(s["definition"])
        self.assertIn("Both copies", s["notes"][-1])
        s = self.one(a=b.member(content(4), 0, 4, 10, layout=0x20201))
        self.assertIn("does not read the layout", s["notes"][0])

    def test_raid_0_over_disks_of_different_sizes(self):
        """Three zones: three disks, then two, then one."""
        sizes = [5, 1, 2]
        for layout, name in ((1, "original"), (2, "alternate"), (0, None)):
            blobs = {"abc"[i]: b.member(
                b"".join((b"%d:%d" % (i, k)).ljust(C) for k in range(n)),
                i, 3, 0, layout=layout) for i, n in enumerate(sizes)}
            s = self.one(**blobs)
            r = opened(blobs, s["definition"])
            got = [r.read_at(i * C, 3).decode() for i in range(r.size // C)]
            # The second zone holds chunks 3 and 4, on disks 0 and 2: counted
            # from the start of the set, 3 is on the second of them.
            middle = ["0:1", "2:1"] if name == "alternate" else ["2:1", "0:1"]
            self.assertEqual(got, ["0:0", "1:0", "2:0"] + middle
                             + ["0:2", "0:3", "0:4"])
            self.assertEqual(bool(s["notes"]), name is None)

    def test_an_image_that_is_not_there(self):
        with self.assertRaises(ValueError) as caught:
            mdraid.look(["/nowhere/x.img"])
        self.assertIn("x.img could not be read", str(caught.exception))


class OneDisk(unittest.TestCase):

    def test_a_mirrors_disk_opens_by_itself(self):
        ext4 = imagebuild_ext4.build_ext4()
        src = Mem(b.member(ext4, 0, 2))
        layout = volume.scan(src)
        rows = [(p["slot"], p["offset"], p.get("detected"))
                for p in layout["partitions"]]
        self.assertEqual(rows[:3], [
            ("Whole image", 0, "Linux RAID"), ("Gap", 512, None),
            ("nas:data", b.DATA, "ext4")])
        p = layout["partitions"][2]
        fs = ntfs.open_fs(volume.region(src, layout, p))
        self.assertTrue(fs.listdir(fs.root_node))
        end = max(p["offset"] + p["size"] for p in layout["partitions"])
        self.assertEqual(end, src.size)

    def test_lvm_on_a_mirror(self):
        """What a NAS makes: the disk, a mirror, a volume group."""
        ext4 = imagebuild_ext4.build_ext4()
        layout = volume.scan(Mem(b.member(imagebuild_lvm.build(ext4), 1, 2,
                                          roles=[1])))
        self.assertIn(("vg/data", "ext4"), [
            (p["slot"], p.get("detected")) for p in layout["partitions"]])

    def test_a_part_of_a_set_says_it_is_one(self):
        layout = volume.scan(Mem(b.member(content(4), 1, 3, 5, roles=[1],
                                          layout=2)))
        p, = layout["partitions"]
        self.assertEqual(p["detected"], "Linux RAID")
        self.assertIn("Member 2 of a Linux RAID 5 set nas:data of 3",
                      p["note"])
        self.assertIn("Assemble the set", p["note"])


    def test_one_disk_of_a_set_without_room_before_its_data(self):
        """Records at the end of the disk (version 1.0): the set's volume
        starts where the disk does, and goes on on the others."""
        lvm = imagebuild_lvm.build(imagebuild_ext4.build_ext4())
        for whole, name in ((lvm, "LVM2"),
                            (imagebuild_ext4.build_ext4(), "ext4")):
            self.assertGreater(len(whole), 256 * 512)
            half = whole[:240 * 512]
            row, = volume.scan(Mem(b.member(
                half, 0, 5, 5, minor=0, layout=2, size=256 * 512)))["partitions"]
            self.assertEqual(row["detected"], "Linux RAID", name)
            self.assertIn("Only a part of each file", row["note"])
            # A set's old records behind a volume that is whole.
            rows = volume.scan(Mem(b.member(
                whole, 0, 5, 5, minor=0, layout=2)))["partitions"]
            self.assertEqual(rows[0]["detected"], name)


class OverTheApi(test_raid_exhibit.Base):

    def test_the_sets_on_some_images(self):
        parts = imagebuild_raid.split(self.fat, 5, 3, C, "left-symmetric")
        paths = []
        for i, part in enumerate(parts):
            paths.append(os.path.join(self.dir, "d%d.img" % i))
            with open(paths[-1], "wb") as fh:
                fh.write(b.member(part, i, 3, 5, layout=2, roles=[i]))
        status, r = self.c.call("POST", "/api/raid/sets",
                                {"paths": paths[::-1]})
        self.assertEqual(status, 200, r)
        d = r["sets"][0]["definition"]
        status, r = self.c.call("POST", "/api/raid/check", {"definition": d})
        self.assertEqual(status, 200, r)
        self.assertEqual(r["definition"]["members"], d["members"])
        self.assertTrue(r["recognised"])
        for bad in (None, [], [1], ["/nowhere/x"], ["a\0b"]):
            status, r = self.c.call("POST", "/api/raid/sets", {"paths": bad})
            self.assertEqual(status, 400, bad)


if __name__ == "__main__":
    unittest.main()
