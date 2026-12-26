"""LVM volume groups over several disks: what the disks say, the images read
as one, and a RAID set as one of the disks."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                            # noqa: E402
import imagebuild_lvm as b                                        # noqa: E402
import imagebuild_md                                              # noqa: E402
import test_raid_exhibit                                          # noqa: E402
from engine import lvm, mdraid, raid, volume                      # noqa: E402
from engine.fs import ntfs                                        # noqa: E402
from test_lvm import Mem                                          # noqa: E402

FS = bytes(imagebuild_ext4.build_ext4())
FS += bytes(-len(FS) % b.EXTENT)
N = len(FS) // b.EXTENT
FIRST = N // 2


def disks(seqnos=(7, 7)):
    """Two disks, the filesystem of vg/data in part on each."""
    vols = [b.volume("data", [b.linear(0, FIRST, "pv0", 1),
                              b.linear(FIRST, N - FIRST, "pv1", 2)]),
            b.volume("near", [b.linear(0, 1, "pv1", 0)])]
    out = []
    for n, seqno in enumerate(seqnos):
        out.append(b.physical(n, b.describe(vols, [0, 1], N + 4, seqno),
                              N + 4))
    b.put(out[0], 1, FS[:FIRST * b.EXTENT])
    b.put(out[1], 2, FS[FIRST * b.EXTENT:])
    b.put(out[1], 0, b"n" * b.EXTENT)
    return [bytes(d) for d in out]


def look(**blobs):
    return mdraid.look(sorted(blobs), lambda p: Mem(
        blobs[os.path.basename(p)]))


def together(blobs, members):
    return raid.RaidImage({"name": "vg", "level": "lvm", "members": members},
                          lambda p: Mem(blobs[os.path.basename(p)]))


def data(image):
    layout = volume.scan(image)
    p = next(p for p in layout["partitions"] if p["slot"] == "vg/data")
    return layout, p, volume.region(image, layout, p)


class Together(unittest.TestCase):

    def test_a_volume_over_two_disks(self):
        one, two = disks()
        r = look(a=two, b=b"\0" * 9999, c=one)
        self.assertEqual(r["notes"],
                         ["b holds no records of a Linux RAID set, "
                          "of LVM, of Windows dynamic disks or of a "
                          "Btrfs volume over several disks."])
        s, = r["sets"]
        self.assertEqual(s["title"], "LVM volume group vg, over 2 disks")
        self.assertEqual(s["definition"]["members"],
                         [{"path": "c"}, {"path": "a"}])
        for order in ("ac", "ca"):
            img = together({"a": two, "c": one},
                           [{"path": p} for p in order])
            layout, p, v = data(img)
            self.assertEqual(v.read_at(0, v.size), FS)
            fs = ntfs.open_fs(v)
            for e in fs.listdir(fs.root_node, "/"):
                if not e.get("is_dir") and e.get("size"):
                    want = fs.read_file(e)
                    got = b"".join(
                        img.read_at(x["absolute"], x["length"])
                        for x in volume.place_runs(
                            layout, p["offset"], fs.stat(e).get("runs") or []))
                    if got:
                        self.assertEqual(got[:len(want)], want)

    def test_disks_start_at_whole_mib_with_zeros_between(self):
        blobs = {"a": b"a" * 1000, "b": b"b" * 5000}
        img = together(blobs, [{"path": "a"}, {"path": "b"}])
        self.assertEqual(img.size, raid.JOIN + 5000)
        self.assertEqual(img.read_at(990, 20), b"a" * 10 + bytes(10))
        self.assertEqual(img.read_at(raid.JOIN - 5, 10),
                         bytes(5) + b"b" * 5)
        self.assertEqual(img.read_at(990, raid.JOIN),
                         b"a" * 10 + bytes(raid.JOIN - 1000) + b"b" * 990)
        self.assertEqual(img.read_at(img.size - 3, 10), b"bbb")
        self.assertEqual(img.findings, [])
        self.assertIn("starts at 0x100000 here",
                      img.info()["acquisition"]["member 2"])

    def test_a_disk_that_is_not_there(self):
        one, two = disks()
        s, = look(a=one)["sets"]
        self.assertIsNone(s["definition"])
        self.assertIn("1 of the group's 2 disks is not among these images",
                      " ".join(s["notes"]))
        layout = volume.scan(Mem(two))
        self.assertIn("LVM disks", layout["partitions"][0]["note"])
        self.assertIn("vg/near", [p["slot"] for p in layout["partitions"]])

    def test_one_disk_with_everything_needs_no_set(self):
        self.assertEqual(look(a=b.build(FS)), {"sets": [], "notes": []})

    def test_the_newest_description_of_the_group_is_used(self):
        one, two = disks((3, 9))
        source = Mem(one + two)
        g, = lvm.groups(source, [(0, len(one)), (len(one), len(two))])[0]
        self.assertEqual(sorted(g.volumes), ["data", "near"])
        self.assertEqual(lvm.across(["a", "b"], [], lambda p: Mem(
            {"a": one, "b": two}[p]))[0][0]["title"],
            "LVM volume group vg, over 2 disks")

    def test_two_copies_of_a_disk(self):
        one, two = disks()
        s, = look(a=one, b=two, c=one)["sets"]
        self.assertEqual([m["path"] for m in s["definition"]["members"]],
                         ["a", "b"])
        self.assertIn("a and c are copies of one disk",
                      " ".join(s["notes"]))
        img = together({"a": one, "b": two, "c": one},
                       [{"path": p} for p in "abc"])
        layout, _, v = data(img)
        self.assertEqual(v.read_at(0, v.size), FS)
        self.assertIn("another copy of the one at 0x0",
                      layout["partitions"][-1]["note"])


class OverSets(unittest.TestCase):

    def test_a_mirror_as_one_of_the_disks(self):
        one, two = disks()
        blobs = {"a": imagebuild_md.member(one, 0, 2),
                 "b": imagebuild_md.member(one, 1, 2), "c": two}
        got = look(**blobs)
        self.assertEqual(got["notes"], [])
        group, mirror = got["sets"]
        self.assertEqual(group["definition"]["members"],
                         [{"set": mirror["definition"]}, {"path": "c"}])
        self.assertEqual(group["notes"], [])
        clean = raid.clean_definition(group["definition"])
        self.assertEqual(raid.clean_definition(clean), clean)
        self.assertEqual([os.path.basename(p)
                          for p in raid.member_paths(clean)], ["a", "b", "c"])
        img = raid.RaidImage(clean,
                             lambda p: Mem(blobs[os.path.basename(p)]))
        _, _, v = data(img)
        self.assertEqual(v.read_at(0, v.size), FS)
        self.assertIn("RAID 1 (2 members)",
                      img.info()["acquisition"]["member 1"])

    def test_which_sets_can_hold_a_set(self):
        inner = {"name": "x", "level": 1,
                 "members": [{"path": "/a"}, {"path": "/b"}]}
        group = {"name": "y", "level": "lvm", "members": [{"set": inner}]}
        raid.clean_definition(group)
        two = dict(inner, members=[{"set": inner, "offset": 512},
                                   {"path": "/c"}])
        clean = raid.clean_definition(two)
        self.assertEqual(clean["members"][0]["offset"], 512)
        three = dict(two, members=[{"set": two}, {"path": "/d"}])
        raid.clean_definition(three)
        for bad in (dict(two, members=[{"set": three}, {"path": "/e"}]),
                    dict(inner, level="zfs", members=[{"set": inner}]),
                    {"name": "z", "level": "lvm", "members": [{"set": group}]},
                    {"name": "z", "level": "lvm", "members": [{"set": 4}]},
                    {"name": "z", "level": "lvm", "members": []},
                    dict(group, members=[{"set": inner}] * 2)):
            self.assertRaises(ValueError, raid.clean_definition, bad)


class OverTheApi(test_raid_exhibit.Base):

    def test_opened_browsed_and_opened_again(self):
        one, two = disks()
        paths = []
        for name, d in (("one.img", one), ("two.img", two)):
            paths.append(os.path.join(self.dir, name))
            with open(paths[-1], "wb") as fh:
                fh.write(d)
        status, r = self.c.call("POST", "/api/raid/sets", {"paths": paths})
        self.assertEqual(status, 200, r)
        d = r["sets"][0]["definition"]
        status, r = self.c.call("POST", "/api/raid/check", {"definition": d})
        self.assertEqual(status, 200, r)
        self.assertTrue(r["recognised"])
        case = self.case_path()
        status, r = self.c.call("POST", "/api/raid/open",
                                {
            "definition": d, "case": case, "examiner": "Alice"})
        self.assertEqual(status, 200, r)
        shown = {p["slot"]: p for p in r["volumes"]["partitions"]}
        self.assertEqual(shown["vg/data"]["detected"], "ext4")
        status, r = self.c.call("GET", "/api/dir?part=%d" %
                                shown["vg/data"]["offset"])
        self.assertEqual(status, 200, r)
        self.assertTrue(self.names(r))
        self.c.call("POST", "/api/case/close", {})
        status, r = self.c.call("POST", "/api/case/open", {"path": case})
        self.assertEqual(status, 200, r)
        self.assertIn("vg/data", [p["slot"] for p in
                                  r["volumes"]["partitions"]])


if __name__ == "__main__":
    unittest.main()
