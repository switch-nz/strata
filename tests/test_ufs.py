"""UFS volumes of both versions and byte orders, and the partition table that
BSD systems keep inside a slice (engine.fs.ufs, engine.bsdlabel)."""

import base64
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ufs as build                                    # noqa: E402
from engine import bsdlabel, volume                               # noqa: E402
from engine.fs import ntfs, ufs                                   # noqa: E402

BS = 8192


def pattern(n, seed):
    return bytes((seed + i * 7 + i // 251) & 0xFF for i in range(n))


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = bytes(data), len(data)

    def read_at(self, offset, length):
        return self.data[offset:offset + length] if offset >= 0 else b""


def named(fs, node=None, path="/"):
    return {e["name"]: e for e in fs.listdir(node, path)}


class Reading(unittest.TestCase):

    def every(self):
        for version in (1, 2):
            for order in "<>":
                yield version, order

    def test_files_folders_and_links(self):
        for version, order in self.every():
            with self.subTest(version=version, order=order):
                v = build.Volume(version, order)
                small, large = pattern(3000, 1), pattern(14 * BS + 5, 2)
                v.file("small", small)
                v.file("empty", b"")
                v.file("large", large)
                holes = bytearray(pattern(16 * BS, 3))
                holes[BS:3 * BS] = bytes(2 * BS)
                holes[13 * BS:15 * BS] = bytes(2 * BS)
                v.file("holes", bytes(holes), holes=(1, 2, 13, 14))
                v.link("short", b"small")
                v.link("long", b"x" * 300)
                sub = v.folder("Folder")
                for i in range(60):
                    v.file("name %d" % i, b"%d" % i, sub)
                fs = ntfs.open_fs(Mem(v.finish()))
                self.assertIsInstance(fs, ufs.UfsFS)
                self.assertEqual(fs.name, "UFS%d" % version)
                got = named(fs)
                self.assertEqual(list(got), [
                    "Folder", "empty", "holes", "large", "long", "short",
                    "small"])
                for name, want in (("small", small), ("large", large),
                                   ("holes", bytes(holes)), ("empty", b""),
                                   ("short", b"small"), ("long", b"x" * 300)):
                    self.assertEqual(fs.read_file(got[name]), want, name)
                    self.assertEqual(got[name]["size"], len(want))
                    self.assertFalse(got[name]["deleted"])
                self.assertEqual(fs.read_range(got["large"], 12 * BS - 3, 9),
                                 large[12 * BS - 3:12 * BS + 6])
                e = got["small"]
                self.assertEqual(
                    (e["mode"], e["uid"], e["gid"], e["links"]),
                    ("-rw-r--r--", 1001, 1002, 1))
                self.assertEqual(e["modified"], "2023-11-14T22:13:20.500000Z")
                self.assertEqual(e["created"], "2023-11-14T22:13:15Z"
                                 if version == 2 else None)
                inside = named(fs, got["Folder"]["inode"], "/Folder")
                self.assertEqual(len(inside), 60)
                self.assertEqual(inside["name 59"]["path"], "/Folder/name 59")
                self.assertEqual(fs.read_file(inside["name 59"]), b"59")
                self.assertEqual(fs.damage_texts(), [])

    def test_where_the_content_is(self):
        v = build.Volume()
        v.file("a", pattern(BS + 1500, 1))
        fs = ufs.UfsFS(Mem(v.finish()))
        info = fs.stat(named(fs)["a"])
        self.assertEqual(sum(r["length"] for r in info["runs"]), BS + 2048)
        self.assertEqual(info["slack"]["length"], 548)
        self.assertEqual(info["mapping"], "block list")
        self.assertEqual(sum(b - a for a, b in fs.allocated_extents()),
                         BS + 2048)
        self.assertEqual(fs.info()["last_mounted_on"], "/mnt")

    def test_a_block_list_of_two_levels(self):
        v = build.Volume(2, block=4096, groups=3, group_blocks=512)
        count = 12 + 512 + 20
        data = b"".join(struct.pack("<I", n) * 1024 for n in range(count))
        v.file("a", data)
        fs = ufs.UfsFS(Mem(v.finish()))
        self.assertEqual(fs.read_file(named(fs)["a"]), data)

    def test_attributes(self):
        long = pattern(600, 5)
        area = build.attributes([(1, b"note", b"hello"), (0, b"", b"free sp."),
                                 (2, b"posix1e.acl_access", long)])
        v = build.Volume()
        v.file("a", b"x", xattrs=area, flags=0x20001)
        fs = ufs.UfsFS(Mem(v.finish()))
        info = fs.stat(named(fs)["a"])
        self.assertEqual(
            [(x["name"], base64.b64decode(x["value"]))
             for x in info["xattrs"]],
            [("user.note", b"hello"), ("system.posix1e.acl_access", long)])
        self.assertIn("system immutable", info["flags"])
        self.assertIn("nodump", info["flags"])

    def test_folders_of_the_old_form(self):
        for order in "<>":
            v = build.Volume(1, order, new_folders=False)
            v.file("name", b"abc")
            v.gone("old")
            got = named(ufs.UfsFS(Mem(v.finish())))
            self.assertEqual((got["name"]["type"], got["name"]["uid"]),
                             ("file", 1001))
            self.assertTrue(got["old"]["deleted"])

    def test_a_snapshot_shows_the_volume_as_it_was(self):
        v = build.Volume()
        num = v.file("f", b"now")
        size = len(v.out)
        old = pattern(BS, 9)
        pointers = [0] * 15
        pointers[3], pointers[4], pointers[5] = 1, v.take(8), 2
        v.put(pointers[4], old)
        snap = v._new(2, "snap", "file")
        v.node(snap, "file", size, pointers, flags=0x200000)
        data = v.finish()
        fs = ufs.UfsFS(Mem(data))
        got = named(fs)
        want = bytearray(data)
        want[3 * BS:4 * BS] = want[5 * BS:6 * BS] = bytes(BS)
        want[4 * BS:5 * BS] = old
        self.assertEqual(fs.read_file(got["snap"]), bytes(want))
        self.assertIn("a snapshot", fs.stat(got["snap"])["note"])
        self.assertEqual(num, got["f"]["inode"])

    def test_a_snapshot_of_a_very_long_volume(self):
        """Parts that did not change are one run, not a step for each block."""
        v = build.Volume()
        snap = v._new(2, "snap", "file")
        blocks = 12 + 1024 + (1 << 20) + (1 << 29)
        v.node(snap, "file", blocks * BS, [0] * 15, flags=0x200000)
        fs = ufs.UfsFS(Mem(v.finish()))
        got = fs._map(fs.inode(snap), blocks)
        self.assertEqual(got, [(0, 0, blocks)])


class Deleted(unittest.TestCase):

    def test_names_left_in_the_folder(self):
        v = build.Volume()
        kept = v.file("kept", b"kept")
        v.gone("gone.txt")
        v.gone("reused", num=kept)
        v.gone("folder that went", "dir")
        full = v.folder("full")
        for i in range(15):
            v.file("a name of 20 bytes%02d" % i, b"", full)
        v.gone("first of a sector", folder=full)
        fs = ufs.UfsFS(Mem(v.finish()))
        got = named(fs)
        self.assertEqual({n for n, e in got.items() if e["deleted"]},
                         {"gone.txt", "folder that went"})
        e = got["gone.txt"]
        self.assertIn("carving", fs.stat(e)["recovery"])
        with self.assertRaises(ValueError):
            fs.read_file(e)
        self.assertTrue(got["folder that went"]["is_dir"])
        self.assertEqual(fs.listdir(got["folder that went"]["inode"]), [])
        e = named(fs, got["full"]["inode"])["first of a sector"]
        self.assertEqual((e["deleted"], e["inode"], e["number"]),
                         (True, 0, 0))
        self.assertIn("number was cleared", fs.stat(e)["recovery"])
        self.assertEqual(fs.read_file(e), b"")


class WaitingJournal(unittest.TestCase):
    """What NetBSD's journal holds and the volume does not have yet."""

    def pair(self, version=2, order="<"):
        """The volume before and after some changes."""
        def make(after):
            v = build.Volume(version, order, group_blocks=192)
            v.file("stays", pattern(9000, 1))
            v.file("removed", b"old") if not after else v.gone("removed")
            v.file("grows", pattern(20000 if after else 300, 2))
            if after:
                sub = v.folder("new folder")
                v.file("inside", pattern(700, 3), sub)
            return v.finish()
        return make(False), make(True)

    def check(self, raw, new):
        fs = ufs.UfsFS(Mem(raw))
        self.assertFalse(fs.replayed["damaged"])
        got, want = named(fs), named(ufs.UfsFS(Mem(new)))
        self.assertEqual({n: (e["size"], e["deleted"])
                          for n, e in got.items()},
                         {n: (e["size"], e["deleted"])
                          for n, e in want.items()})
        self.assertEqual(fs.read_file(got["grows"]), pattern(20000, 2))
        inside = named(fs, got["new folder"]["inode"], "/new folder")
        self.assertEqual(fs.read_file(inside["inside"]), pattern(700, 3))
        self.assertIn("journal (WAPBL)", fs.info()["features"])
        return fs

    def test_the_last_changes_are_shown(self):
        for version in (1, 2):
            for order in "<>":
                for at_end in (False, True):
                    for turn in (0, 1):
                        with self.subTest(version=version, order=order,
                                          at_end=at_end, turn=turn):
                            old, new = self.pair(version, order)
                            raw = build.with_journal(
                                old, new, order, version, 200, at_end,
                                turn=turn)
                            self.check(raw, new)

    def test_a_journal_that_has_come_round(self):
        old, new = self.pair()
        for start in (150, 190, 197):
            for size in (512, 1024):
                with self.subTest(start=start, size=size):
                    raw = build.with_journal(old, new, blocks=200,
                                             start=start, size=size)
                    self.check(raw, new)

    def test_a_place_that_was_revoked_keeps_its_content(self):
        old, new = self.pair()
        v = ufs.UfsFS(Mem(old))
        e = named(v)["stays"]
        at = v.runs(v.inode(e["inode"]))[0]["offset"]
        raw = build.with_journal(old, new, blocks=200,
                                 extra=[(at // 512, 4)])
        fs = self.check(raw, new)
        self.assertEqual(fs.read_file(named(fs)["stays"]), pattern(9000, 1))

    def test_the_note_on_the_volume(self):
        old, new = self.pair()
        raw = build.with_journal(old, new, blocks=200)
        note = volume.scan(Mem(raw))["partitions"][0]["note"]
        self.assertIn("replayed the journal in memory", note)
        self.assertIn("NetBSD", note)

    def test_a_damaged_journal_is_not_used(self):
        old, new = self.pair()
        whole = build.with_journal(old, new, blocks=200)
        at = len(old) - 200 * 512
        for what, where, value in (
                ("the last record", None, b"\xFF" * 4),
                ("a length", at + 2 * 512 + 4, b"\xFF" * 4),
                ("both headers", at, bytes(1024))):
            with self.subTest(what):
                raw = bytearray(whole)
                if where is None:
                    where = raw.rindex(struct.pack("<I", 0x5741424F))
                raw[where:where + len(value)] = value
                fs = ufs.UfsFS(Mem(raw))
                self.assertTrue(fs.replayed["damaged"])
                self.assertEqual(fs.read_file(named(fs)["removed"]), b"old")
                note = volume.scan(Mem(raw))["partitions"][0]["note"]
                self.assertIn("could not read", note)

    def test_an_empty_journal_and_another_systems_flag(self):
        old, _ = self.pair()
        raw = bytearray(build.with_journal(old, old, blocks=200))
        at = len(old) - 200 * 512
        raw[at + 512:at + 1024] = raw[at:at + 512]
        fs = ufs.UfsFS(Mem(raw))
        self.assertIsNone(fs.replayed)
        fs = ufs.UfsFS(Mem(build.Volume(flags=0x100).finish()))
        self.assertIsNone(fs.replayed)
        self.assertIn("NFSv4 access lists", fs.info()["features"])

    def test_netbsds_volume_with_attributes(self):
        v = build.Volume()
        v.file("a", b"content", xattrs=build.attributes([(1, b"n", b"v")]))
        raw = v.finish().replace(struct.pack("<I", 0x19540119),
                                 struct.pack("<I", 0x19012038))
        part = volume.scan(Mem(raw))["partitions"][0]
        self.assertEqual(part["detected"], "UFS2")
        fs = ntfs.open_fs(Mem(raw))
        e = named(fs)["a"]
        self.assertEqual(fs.read_file(e), b"content")
        self.assertEqual(fs.stat(e)["xattrs"][0]["name"], "user.n")


class Damaged(unittest.TestCase):

    def test_a_block_list_that_leads_outside(self):
        v = build.Volume()
        num = v.file("a", pattern(20 * BS, 1))
        v.file("b", b"b")
        data = bytearray(v.finish())
        at = v.inode_offset(num)
        for where, text in ((112 + 8, "outside the volume"),
                            (208, "says where a file's content is")):
            bad = bytearray(data)
            struct.pack_into("<q", bad, at + where, 1 << 40)
            fs = ufs.UfsFS(Mem(bad))
            e = named(fs)["a"]
            good = BS if where == 120 else 12 * BS
            self.assertEqual(fs.read_range(e, 0, good), pattern(good, 1))
            with self.assertRaises(ValueError):
                fs.read_file(e)
            self.assertIn(text, " ".join(fs.damage_texts()))
            self.assertEqual(fs.damage.of(e["id"])[0],
                             fs.damage_texts()[0].split(" Where: ")[0])

    def test_folders_and_inodes(self):
        v = build.Volume()
        sub = v.folder("sub")
        for i in range(40):
            v.file("file number %02d" % i, b"", sub)
        data = v.finish()
        fs = ufs.UfsFS(Mem(data))
        block = fs.runs(fs.inode(sub))[0]["offset"]
        bad = bytearray(data)
        struct.pack_into("<H", bad, block + 512 + 4, 3)
        fs = ufs.UfsFS(Mem(bad))
        self.assertEqual(len(named(fs, sub)), 20)
        self.assertIn("folder's names is damaged",
                      " ".join(fs.damage_texts()))
        bad = bytearray(data)
        at = v.inode_offset(sub)
        bad[at:at + 256] = bytes(256)
        fs = ufs.UfsFS(Mem(bad))
        e = named(fs)["sub"]
        self.assertEqual((e["inode"], e["type"]), (-sub, "dir"))
        self.assertIn("inode is damaged or empty",
                      " ".join(fs.damage_texts()))

    def test_a_folder_longer_than_the_volume(self):
        v = build.Volume()
        sub = v.folder("sub")
        v.file("a", b"", sub)
        data = bytearray(v.finish())
        at = v.inode_offset(sub)
        # A damaged flag makes it a snapshot file, which is one long run.
        struct.pack_into("<Q", data, at + 16, 1 << 44)
        struct.pack_into("<I", data, at + 88, 0x200000)
        fs = ufs.UfsFS(Mem(data))
        self.assertIn("a", named(fs, sub))
        self.assertIn("folder's names is damaged",
                      " ".join(fs.damage_texts()))

    def test_a_lost_first_superblock(self):
        for version in (1, 2):
            v = build.Volume(version)
            v.file("a", b"abc")
            data = bytearray(v.finish())
            data[:v.first + 2048] = bytes(v.first + 2048)
            layout = volume.scan(Mem(data))
            p = layout["partitions"][0]
            self.assertEqual(p["detected"], "UFS%d" % version)
            self.assertIn("superblock of this volume is lost", p["note"])
            fs = ntfs.open_fs(volume.region(Mem(data), layout, p))
            self.assertEqual(fs.read_file(named(fs)["a"]), b"abc")

    def test_superblocks_that_make_no_sense(self):
        data = build.Volume().finish()
        for at, value in ((48, 12345), (44, 0), (184, 7), (188, 1), (20, 0)):
            bad = bytearray(data)
            struct.pack_into("<i", bad, 65536 + at, value)
            self.assertIsNone(ufs.detect(Mem(bad)))
        # A copy that lies where the superblock of another volume would.
        self.assertIsNone(ufs.detect(Mem(data[73728 - 65536 + 8192:])))


class Disks(unittest.TestCase):

    def disk(self, kind, label, at=512, parts=((63, 4000),)):
        """A disk with one slice from sector 63 that has `label` in it and a
        volume at sector 200 and at 5000."""
        out = bytearray(12000 * 512)
        out[450:462] = struct.pack("<B3xII", kind, 63, 11000)
        out[510:512] = b"\x55\xAA"
        for sector, name in ((200, "one"), (5000, "two")):
            v = build.Volume(label=name, groups=2)
            v.file(name, name.encode())
            data = v.finish()
            out[sector * 512:sector * 512 + len(data)] = data
        out[63 * 512 + at:63 * 512 + at + len(label)] = label
        return Mem(out)

    def test_the_partitions_in_a_slice(self):
        two = 2 * 128 * 16
        rows = [(7, 200, two), (1, 200 + two, 100), (0, 63, 11000),
                (7, 5000, two)]
        relative = [(k, a - 63, n) for k, a, n in rows]
        for kind, label, at in (
                (0xA5, build.disklabel(rows), 512),
                (0xA5, build.disklabel(relative), 512),
                (0xA9, build.disklabel(rows), 512),
                (0xA5, build.disklabel(rows, ">"), 64),
                (0xA6, build.disklabel(
                    rows[:2] + [(0, 0, 12000)] + rows[3:], openbsd=True),
                    512)):
            layout = volume.scan(self.disk(kind, label, at))
            got = [(p["slot"], p["type"], p["detected"], p["label"],
                    p["start_sector"]) for p in layout["partitions"]
                   if p["allocated"]]
            self.assertEqual(got, [
                ("MBR 1, a", "BSD UFS", "UFS2", "one", 200),
                ("MBR 1, b", "BSD swap", None, None, 200 + two),
                ("MBR 1, d", "BSD UFS", "UFS2", "two", 5000)])
            self.assertIn("BSD disklabel", " ".join(layout["findings"]))
            self.assertFalse(any("table says" in (p.get("note") or "")
                                 for p in layout["partitions"]))

    def test_a_disk_with_a_label_and_nothing_else(self):
        disk = self.disk(0, build.disklabel([]))
        out = bytearray(disk.data)
        out[446:512] = bytes(66)
        label = build.disklabel([(7, 200, 4096), (0, 0, 0), (0, 0, 12000)])
        out[512:512 + len(label)] = label
        layout = volume.scan(Mem(out))
        self.assertEqual(layout["scheme"], "BSD disklabel")
        self.assertEqual([p["detected"] for p in layout["partitions"]
                          if p["slot"] == "a"], ["UFS2"])

    def test_a_damaged_label_is_not_used(self):
        good = build.disklabel([(7, 200, 4096)])
        self.assertIsNotNone(bsdlabel._parse(good, "<"))
        for at in (0, 40, 132, 138, 150):
            bad = bytearray(good)
            bad[at] ^= 1
            self.assertIsNone(bsdlabel._parse(bytes(bad), "<"))
        layout = volume.scan(self.disk(0xA5, bytes(200)))
        self.assertEqual([p["slot"] for p in layout["partitions"]
                          if p["allocated"]], ["MBR 1"])

    def test_a_volume_no_partition_covers(self):
        out = bytearray(6000 * 512)
        out[450:462] = struct.pack("<B3xII", 7, 5500, 400)
        out[510:512] = b"\x55\xAA"
        v = build.Volume(groups=2)
        v.file("a", b"abc")
        data = v.finish()
        out[63 * 512:63 * 512 + len(data)] = data
        got = [(p["start_sector"], p["size"]) for p in volume.scan(Mem(out))[
            "partitions"] if p.get("detected") == "UFS2"]
        self.assertEqual(got, [(63, len(data))])

    def test_one_not_unmounted_cleanly_says_so(self):
        for clean, flags, text in ((0, 0, "not unmounted cleanly"),
                                   (2, 0, "not unmounted cleanly"),
                                   (0, 0x40, "gjournal"), (1, 0, None)):
            v = build.Volume(clean=clean, flags=flags)
            note = volume.scan(Mem(v.finish()))["partitions"][0].get("note")
            if text:
                self.assertIn(text, note)
            else:
                self.assertIsNone(note)


if __name__ == "__main__":
    unittest.main()
