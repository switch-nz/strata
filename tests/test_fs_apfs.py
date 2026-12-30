"""Unit tests for the APFS reader (engine.fs.apfs), fed synthetic
container images from imagebuild_apfs, including snapshot listing and
read-only snapshot volume access."""

import os
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_apfs as build                               # noqa: E402
from engine import server, volume                             # noqa: E402
from engine.ewf import OffsetReader                           # noqa: E402
from engine.fs import apfs                                    # noqa: E402
from engine.fs.ntfs import open_fs                            # noqa: E402


class MemImage(object):
    """The read_at/size surface an image object offers, over bytes."""

    bytes_per_sector = 512

    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + length]


def mount(data):
    """Open a filesystem the way the server does: OffsetReader -> open_fs."""
    img = MemImage(data)
    return open_fs(OffsetReader(img, 0, img.size))


class ApfsFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fs = mount(build.build_apfs())

    def by_name(self, fs, name):
        entries = {e["name"]: e for e in fs.listdir(2, "/")}
        return entries[name]


class Detection(ApfsFixture):
    def test_open_fs_detects_apfs(self):
        self.assertIsInstance(self.fs, apfs.ApfsVolume)
        self.assertEqual(self.fs.name, "APFS")

    def test_info_reports_volume_fields(self):
        info = self.fs.info()
        self.assertEqual(info["type"], "APFS")
        self.assertEqual(info["label"], build.LABEL.decode())
        self.assertEqual(info["uuid"], build.UUID.hex())
        self.assertFalse(info["encrypted"])

    def test_live_volume_lists_file(self):
        entries = self.fs.listdir(2, "/")
        self.assertEqual([e["name"] for e in entries], ["live.txt"])
        self.assertEqual(self.fs.read_file(entries[0]), build.LIVE_TXT)


class Times(unittest.TestCase):
    def test_a_time_before_1970(self):
        self.assertEqual(apfs.apfs_time((1 << 64) - 315619200 * 10 ** 9),
                         "1960-01-01T00:00:00Z")


class Volumes(unittest.TestCase):
    """The volumes of a container are read each by itself. Up to 0.19.0 only
    the first was, and nothing said that there were more."""

    BASE = 1 << 20

    def setUp(self):
        self.img = MemImage(bytes(self.BASE) + build.build_two_volumes())
        self.layout = volume.Layout({"partitions": [{
            "scheme": "GPT", "slot": "0", "type": "Apple APFS",
            "detected": "APFS", "label": None, "offset": self.BASE,
            "size": self.img.size - self.BASE, "allocated": True}]})
        volume.open_apfs(self.img, self.layout)
        self.first, self.second = self.layout["partitions"]

    def fs(self, part):
        return open_fs(volume.region(self.img, self.layout, part))

    def test_each_is_listed_and_read(self):
        self.assertEqual(self.first["label"], build.LABEL.decode())
        self.assertIn("holds 2 volumes", self.first["note"])
        self.assertEqual(self.second["name"], build.SECOND_LABEL.decode())
        self.assertIn("as its Data volume", self.second["note"])
        self.assertEqual(self.second["offset"],
                         self.BASE + build.NEXT_FREE * build.BLOCK_SIZE)
        self.assertEqual([e["name"] for e in self.fs(self.first).listdir()],
                         ["live.txt"])
        fs = self.fs(self.second)
        self.assertEqual(fs.info()["uuid"], build.SECOND_UUID.hex())
        self.assertEqual(fs.info()["role"], "Data")
        self.assertEqual(fs.info()["files"], 1)
        self.assertEqual([e["name"] for e in fs.listdir()], ["clone.txt"])

    def test_content_filed_under_another_number(self):
        fs = self.fs(self.second)
        e = fs.listdir()[0]
        self.assertEqual(fs.read_file(e), build.CLONE_TXT)
        self.assertEqual(fs.read_range(e, 5, 3), build.CLONE_TXT[5:8])
        run = fs.stat(e)["runs"][0]
        self.assertEqual(self.img.read_at(self.BASE + run["offset"], 4),
                         build.CLONE_TXT[:4])
        # The same place, as the app works it out.
        at = self.second["offset"]
        self.assertFalse(volume.placed_plainly(self.layout, at))
        self.assertEqual(volume.place(self.layout, at, run["offset"]),
                         self.BASE + run["offset"])

    def test_space_another_volume_uses_is_not_free(self):
        for part in (self.first, self.second):
            used = self.fs(part).allocated_extents()
            for block in (build.BLK_LIVE_FILE, build.NEXT_FREE + 4):
                at = block * build.BLOCK_SIZE
                self.assertTrue(any(a <= at < b for a, b in used))

    def test_a_scan_lists_them(self):
        img = MemImage(build.build_two_volumes())
        got = volume.scan(img)["partitions"]
        self.assertEqual([p["detected"] for p in got], ["APFS", "APFS"])
        self.assertEqual(got[1]["slot"], "Whole image, volume 2")
        self.assertEqual({i["key"] for i in volume.identities(img)},
                         {"apfs:" + build.UUID.hex(),
                          "apfs:" + build.SECOND_UUID.hex()})


class LostExtent(unittest.TestCase):
    """The record of a file's middle part is gone. What follows stays where
    it is, and the file is not given as if it had a hole."""

    def setUp(self):
        block, first = build.BLOCK_SIZE, build.BLK_LIVE_FILE
        pairs = [
            (k, build.inode_value(3, 2, 3 * block) if
             k == struct.pack("<Q", (build.TYPE_INODE << 60) | 3) else v)
            for k, v in build.LIVE_CATALOG
            if struct.unpack_from("<Q", k)[0] >> 60 != build.TYPE_FILE_EXTENT]
        pairs += [(struct.pack("<QQ", (build.TYPE_FILE_EXTENT << 60) | 3,
                               n * block),
                   build.extent_value(block, first + n // 2))
                  for n in (0, 2)]
        with mock.patch.object(build, "LIVE_CATALOG", pairs):
            self.fs = mount(build.build_apfs_no_snapshots())
        self.entry = self.fs.listdir()[0]

    def test_it_is_refused(self):
        with self.assertRaisesRegex(ValueError, "offset 4096 on"):
            self.fs.read_file(self.entry)
        self.assertEqual([(r["logical"], bool(r.get("unknown"))) for r in
                          self.fs.stat(self.entry)["runs"]],
                         [(0, False), (4096, True), (8192, False)])

    def test_the_parts_that_are_known_are_read(self):
        block = build.BLOCK_SIZE
        self.assertEqual(self.fs.read_file(self.entry, block),
                         build.LIVE_TXT.ljust(block, b"\0"))
        self.assertEqual(self.fs.read_range(self.entry, 2 * block, 9),
                         build.OLD_TXT.ljust(9, b"\0")[:9])


class Links(unittest.TestCase):
    """macOS keeps where a symbolic link leads in an attribute."""

    def setUp(self):
        self.fs = mount(build.build_links())

    def test_the_time_zone(self):
        got = server._detect_timezone(None, self.fs, None)
        self.assertEqual([z.name for z in got], ["Pacific/Auckland"])

    def test_a_startup_item_that_is_a_link(self):
        got = server._read_autostart(None, None, self.fs, None,
                                     lambda _: None)
        self.assertEqual([(x["name"], x["source"]) for x in got["items"]], [
            ("org.example.linked",
             "/Library/LaunchDaemons/org.example.linked.plist")])
        self.assertEqual(got["findings"], [])


class Snapshots(ApfsFixture):
    def test_snapshots_lists_one(self):
        snaps = self.fs.snapshots()
        self.assertEqual(len(snaps), 1)
        snap = snaps[0]
        self.assertEqual(snap["name"], build.SNAP_NAME)
        self.assertEqual(snap["xid"], build.SNAP_XID)
        self.assertEqual(snap["created_at"], "2023-11-14T22:13:20Z")
        self.assertEqual(snap["inum"], 3)
        self.assertFalse(snap["dataless"])

    def test_a_block_number_that_is_an_objects_number_too(self):
        # As on a public macOS 13 disk: the snapshot list was looked for in
        # another object's block, and the volume was said to be damaged.
        fs = mount(build.build_image(build.snap_meta_kv(), sorted(
            build.LIVE_OMAP_PAIRS + [
                (build.BLK_SNAP_META, build.BLK_LIVE_FILE, build.LIVE_XID),
                (build.BLK_SNAP_SBLOCK, build.BLK_OLD_FILE, build.LIVE_XID)],
            key=lambda x: (x[0], x[2]))))
        self.assertEqual([s["name"] for s in fs.snapshots()],
                         [build.SNAP_NAME])
        self.assertFalse(fs.damage)
        self.assertEqual([e["name"] for e in fs.snapshot_volume(
            build.SNAP_NAME).listdir(2, "/")], ["old.txt"])

    def test_snapshot_volume_reads_old_contents(self):
        sv = self.fs.snapshot_volume(build.SNAP_NAME)
        self.assertEqual(sv.snap_name, build.SNAP_NAME)
        entries = sv.listdir(2, "/")
        self.assertEqual([e["name"] for e in entries], ["old.txt"])
        entry = entries[0]
        self.assertEqual(sv.read_file(entry), build.OLD_TXT)
        self.assertEqual(sv.read_range(entry, 1, 2), b"ld")
        self.assertEqual(sv.stat(entry)["object_id"], 3)
        self.assertEqual(sv.stat(entry)["mode"], "0o100644")

    def test_the_volume_shows_its_newest_catalog(self):
        self.assertEqual([e["name"] for e in self.fs.listdir()],
                         ["live.txt"])

    def test_what_was_deleted_from_the_object_map_is_not_used(self):
        data = bytearray(build.build_apfs())
        at = build.BLK_VOL_OMAP_TREE * build.BLOCK_SIZE
        end = at + build.BLOCK_SIZE - 40
        for value in (end - 16, end):
            if struct.unpack_from("<Q", data, value + 8)[0] == \
                    build.BLK_CATALOG:
                struct.pack_into("<I", data, value, 1)
        data[at:at + 8] = bytes(8)
        data[at:at + build.BLOCK_SIZE] = build.seal(
            bytes(data[at:at + build.BLOCK_SIZE]))
        self.assertEqual(mount(bytes(data)).listdir(), [])
        self.assertEqual([e["name"] for e in mount(bytes(data))
                          .snapshot_volume(build.SNAP_NAME).listdir()],
                         ["old.txt"])

    def test_a_damaged_list_of_them_is_told(self):
        data = bytearray(build.build_apfs())
        at = build.BLK_SNAP_META * build.BLOCK_SIZE
        data[at:at + build.BLOCK_SIZE] = b"\xff" * build.BLOCK_SIZE
        fs = mount(bytes(data))
        self.assertEqual(fs.snapshots(), [])
        self.assertTrue(fs.damage_texts()[0].startswith(apfs.BAD_SNAPSHOTS))

    def test_unknown_snapshot_name_raises(self):
        self.assertRaises(ValueError, self.fs.snapshot_volume, "nope")


class Sealed(unittest.TestCase):
    """The system volume of a Mac since macOS 11 was listed as empty and
    called damaged."""

    def test_it_is_read(self):
        fs = mount(build.build_sealed()[0])
        entry, = fs.listdir()
        self.assertEqual(entry["name"], "sealed.txt")
        self.assertEqual(fs.read_file(entry), build.SEALED_TXT)
        self.assertEqual(fs.damage_texts(), [])
        self.assertEqual(fs.info()["findings"], [])
        self.assertEqual(fs.find_lost(), {})

    def test_a_changed_block_is_told_by_its_hash(self):
        data, leaf = build.build_sealed()
        at = data.index(b"sealed.txt", leaf * build.BLOCK_SIZE)
        fs = mount(data[:at] + b"S" + data[at + 1:])
        self.assertEqual([e["name"] for e in fs.listdir()], ["Sealed.txt"])
        said, = fs.damage_texts()
        self.assertTrue(said.startswith(apfs.BAD_CATALOG))
        self.assertIn("block %d" % leaf, said)


class DamageOfAnother(unittest.TestCase):
    def test_it_is_not_this_volumes(self):
        """What the search for deleted files found damaged in one volume was
        said of every other volume of the container."""
        data = bytearray(build.build_two_volumes())
        container = apfs.ApfsContainer(MemImage(bytes(data)))
        first, second = container.volumes()
        at = second.resolve(second.root_tree_oid) * build.BLOCK_SIZE
        data[at + 3000] ^= 1
        fs = mount(bytes(data))
        fs.find_lost()
        self.assertEqual(fs.damage_texts(), [])
        self.assertEqual(apfs.ApfsContainer(MemImage(bytes(data)))
                         .volumes()[0].damage_texts(), [])


class NoSnapshots(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fs = mount(build.build_apfs_no_snapshots())

    def test_snapshots_empty(self):
        self.assertEqual(self.fs.snapshots(), [])

    def test_live_volume_still_reads(self):
        entries = self.fs.listdir(2, "/")
        self.assertEqual([e["name"] for e in entries], ["live.txt"])
        self.assertEqual(self.fs.read_file(entries[0]), build.LIVE_TXT)


class DatalessSnapshot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fs = mount(build.build_apfs_dataless())

    def test_snapshots_flags_dataless(self):
        snaps = self.fs.snapshots()
        self.assertEqual(len(snaps), 1)
        self.assertTrue(snaps[0]["dataless"])

    def test_snapshot_volume_rejects_dataless(self):
        with self.assertRaises(ValueError) as ctx:
            self.fs.snapshot_volume(build.SNAP_NAME)
        self.assertIn("dataless", str(ctx.exception))



class TruncatedObjects(unittest.TestCase):
    """Found by coverage-guided fuzzing (#84): an object cut short by the end
    of the image -- a volume superblock or a B-tree node -- was unpacked
    field by field and raised struct.error instead of being refused or
    skipped with a finding."""

    def cut(self, block, keep):
        return build.build_apfs()[:block * build.BLOCK_SIZE + keep]

    def test_truncated_volume_superblock_is_refused(self):
        # Past the APSB magic, short of the fields ApfsVolume reads.
        with self.assertRaises(ValueError):
            mount(self.cut(build.BLK_VOL, 100))

    def test_truncated_container_omap_node_is_refused(self):
        with self.assertRaises(ValueError):
            mount(self.cut(build.BLK_CONT_OMAP_TREE, 40))

    def test_truncated_volume_omap_node_is_skipped_with_a_finding(self):
        fs = mount(self.cut(build.BLK_VOL_OMAP_TREE, 40))
        self.assertEqual(fs.listdir(2, "/"), [])
        self.assertTrue(any("Object map node at block %d is truncated"
                            % build.BLK_VOL_OMAP_TREE in f
                            for f in fs.c.findings))

    def test_short_node_is_refused(self):
        with self.assertRaises(ValueError):
            apfs.BTreeNode(bytes(40), build.BLOCK_SIZE)

    def test_fixed_size_toc_at_the_end_of_the_node(self):
        # Two fixed-size entries whose table of contents starts 4 bytes
        # before the end: the first kvoff_t fits, the second does not.
        buf = bytearray(64)
        struct.pack_into("<HHIHH", buf, 32,
                         apfs.BTNODE_LEAF | apfs.BTNODE_FIXED_KV_SIZE, 0,
                         2, 4, 8)
        node = apfs.BTreeNode(bytes(buf), build.BLOCK_SIZE)
        self.assertEqual(len(list(node.items())), 1)

if __name__ == "__main__":
    unittest.main()
