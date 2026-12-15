"""Classic HFS (engine.fs.hfs), read from synthetic volumes built by
imagebuild_hfs. The same volumes are read by hfsutils and machfs in
tests/crosscheck.py (cases hfs and hfsplus.wrapper), which agree with Strata
on every name, size and content; so does dfVFS's public HFS test image."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_hfs as hb                                   # noqa: E402
import imagebuild_hfsplus as hp                               # noqa: E402
from engine import volume                                     # noqa: E402
from engine.ewf import OffsetReader                           # noqa: E402
from engine.fs import hfs                                     # noqa: E402
from engine.fs.ntfs import open_fs                            # noqa: E402

BIG = bytes((i * 31 + i // 7) & 0xFF for i in range(40000))
RSRC = b"\x00\x00\x01\x00" + bytes(range(256)) * 12


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + length]


def mount(data):
    img = Mem(data)
    return open_fs(OffsetReader(img, 0, img.size))


def find(fs, path):
    node, here = fs.root_node, ""
    for part in path.strip("/").split("/"):
        here += "/" + part
        got = [e for e in fs.listdir(node, here.rsplit("/", 1)[0] or "/")
               if e["name"] == part]
        if not got:
            raise KeyError(path)
        entry = got[0]
        node = entry["cnid"]
    return entry


class ClassicHfs(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.image = hb.build(
            [hb.Dir("Docs", [hb.File("readme.txt", b"hello classic mac\r"),
                             hb.Dir("Inner", [hb.File("deep", b"deep" * 100)])]),
             hb.File("frag.bin", BIG, fragments=7),
             hb.File("app", b"data fork", rsrc=RSRC, ftype=b"APPL",
                     creator=b"MPS ", locked=True),
             hb.File("empty", b""),
             hb.Dir("Café èté", [hb.File("a/b", b"slash")])]
            + [hb.File("f%02d" % i, b"n%d" % i) for i in range(40)],
            name="Old Mac")
        cls.fs = mount(cls.image)

    def test_it_is_opened_as_hfs(self):
        self.assertIsInstance(self.fs, hfs.Hfs)
        self.assertEqual(self.fs.name, "HFS")
        info = self.fs.info()
        self.assertEqual(info["label"], "Old Mac")
        self.assertEqual((info["files"], info["folders"]), (46, 3))
        self.assertEqual(info["cluster_size"], 1024)

    def test_the_tree_and_contents(self):
        self.assertEqual(self.fs.read_file(find(self.fs, "/Docs/readme.txt")),
                         b"hello classic mac\r")
        self.assertEqual(self.fs.read_file(find(self.fs, "/Docs/Inner/deep")),
                         b"deep" * 100)
        self.assertEqual(self.fs.read_file(find(self.fs, "/empty")), b"")
        names = [e["name"] for e in self.fs.listdir(self.fs.root_node, "/")]
        self.assertEqual(len(names), 45)
        self.assertEqual(names[:2], ["Café èté", "Docs"])

    def test_mac_roman_names_and_a_slash_shown_as_a_colon(self):
        e = find(self.fs, "/Café èté/a:b")
        self.assertEqual(self.fs.read_file(e), b"slash")
        self.assertEqual(e["path"], "/Café èté/a:b")

    def test_a_fork_in_more_than_three_pieces_uses_the_overflow_file(self):
        e = find(self.fs, "/frag.bin")
        self.assertEqual(len(e["_data_extents"]), 3)         # in the record
        self.assertEqual(len(self.fs._all_extents(e)), 7)    # and the rest
        self.assertEqual(self.fs.read_file(e), BIG)
        for off, n in ((0, 10), (5115, 20), (39990, 50), (12000, 20000)):
            self.assertEqual(self.fs.read_range(e, off, n), BIG[off:off + n])
        self.assertEqual(self.fs.read_file(e, 100), BIG[:100])
        runs = self.fs.stat(e)["runs"]
        self.assertEqual(len(runs), 7)
        self.assertEqual(sum(r["used"] for r in runs), len(BIG))

    def test_the_resource_fork_is_a_stream(self):
        e = find(self.fs, "/app")
        self.assertEqual(e["size"], 9)
        self.assertEqual(e["resource_size"], len(RSRC))
        self.assertEqual(self.fs.read_file(e, stream="rsrc"), RSRC)
        self.assertEqual(self.fs.read_range(e, 4, 4, "rsrc"), RSRC[4:8])
        info = self.fs.stat(e)
        self.assertIn("resource fork of %d bytes" % len(RSRC), info["note"])
        self.assertEqual(info["finder"]["type"], "APPL")
        self.assertEqual(info["finder"]["creator"], "MPS ")
        self.assertTrue(e["locked"])
        with self.assertRaises(Exception):
            self.fs.read_file(e, stream="other")

    def test_slack_and_runs(self):
        e = find(self.fs, "/Docs/readme.txt")
        info = self.fs.stat(e)
        run = info["runs"][0]
        self.assertEqual(self.image[run["offset"]:run["offset"] + 18],
                         b"hello classic mac\r")
        self.assertEqual(info["slack"]["offset"], run["offset"] + 18)
        self.assertEqual(info["slack"]["length"], 1024 - 18)

    def test_slack_follows_a_run_of_several_blocks(self):
        e = find(self.fs, "/Docs/Inner/deep")             # 400 bytes
        big = find(self.fs, "/frag.bin")                  # 7 runs, 40000
        info = self.fs.stat(big)
        last = info["runs"][-1]
        self.assertGreater(last["length"], 1024)
        self.assertEqual(info["slack"]["offset"], last["offset"] + last["used"])
        self.assertEqual(self.image[info["slack"]["offset"] - 8:
                                   info["slack"]["offset"]], BIG[-8:])
        self.assertTrue(e)

    def test_times_are_local_with_no_zone(self):
        e = find(self.fs, "/Docs/readme.txt")
        self.assertEqual(e["created"], "1999-01-24T05:20:00")
        self.assertFalse(e["modified"].endswith("Z"))
        self.assertTrue(any("local time" in f
                            for f in self.fs.info()["findings"]))

    def test_entry_by_node_gives_the_path(self):
        e = find(self.fs, "/Docs/Inner/deep")
        got = self.fs.entry_by_node(e["cnid"])
        self.assertEqual(got["path"], "/Docs/Inner/deep")
        self.assertIsNone(self.fs.entry_by_node(999999))

    def test_the_partition_is_recognised_and_labelled(self):
        img = Mem(self.image)
        self.assertEqual(volume.probe_vbr(img, 0), "HFS")
        self.assertEqual(volume.volume_label(img, 0, "HFS"), "Old Mac")

    def test_allocated_extents_cover_every_fork(self):
        spans = self.fs.allocated_extents()
        self.assertIn((0, self.fs.data_offset), spans)
        self.assertEqual(self.fs.cluster_size, 1024)
        e = find(self.fs, "/frag.bin")
        for r in self.fs.stat(e)["runs"]:
            self.assertIn((r["offset"], r["offset"] + r["length"]), spans)

    def test_the_volume_map_draws_the_structures(self):
        from engine import volmap
        got = volmap.volume_map(self.fs, len(self.image))
        self.assertTrue(got["covered"])
        names = {sp["name"]: sp for sp in got["spans"]}
        mdb = names["Master directory block"]
        self.assertEqual(self.image[mdb["offset"]:mdb["offset"] + 2], b"BD")
        alt = names["Alternate master directory block"]
        self.assertEqual(self.image[alt["offset"]:alt["offset"] + 2], b"BD")
        self.assertIn("Catalog", names)


class Damage(unittest.TestCase):

    def test_a_volume_not_unmounted_cleanly_says_so(self):
        fs = mount(hb.build([hb.File("a", b"x")], dirty=True))
        self.assertTrue(any("not unmounted cleanly" in f
                            for f in fs.info()["findings"]))

    def test_a_bad_block_size_is_refused(self):
        img = bytearray(hb.build([hb.File("a", b"x")]))
        struct.pack_into(">I", img, 1024 + 20, 1000)
        with self.assertRaises(ValueError):
            hfs.Hfs(Mem(bytes(img)))

    def test_a_catalog_cut_short_lists_what_it_can(self):
        img = hb.build([hb.File("f%02d" % i, b"x") for i in range(60)])
        fs = mount(img)
        mdb = img[1024:1536]
        alloc = struct.unpack_from(">H", mdb, 28)[0] * 512
        bs = struct.unpack_from(">I", mdb, 20)[0]
        start = struct.unpack_from(">H", mdb, 150)[0]
        size = struct.unpack_from(">I", mdb, 146)[0]
        at = alloc + start * bs + 2 * 512          # from the second leaf on
        end = alloc + start * bs + size
        cut = img[:at] + bytes(end - at) + img[end:]
        fs = mount(cut)
        got = fs.listdir(fs.root_node, "/")
        self.assertLess(len(got), 60)
        for e in got:
            self.assertEqual(fs.read_file(e), b"x")

    def test_an_overflow_record_that_does_not_follow_on_is_not_joined(self):
        img = bytearray(hb.build([hb.File("frag", BIG, fragments=5)]))
        mdb = img[1024:1536]
        alloc = struct.unpack_from(">H", mdb, 28)[0] * 512
        bs = struct.unpack_from(">I", mdb, 20)[0]
        start = struct.unpack_from(">H", mdb, 134)[0]
        leaf = alloc + start * bs + 512                 # node 1
        off = struct.unpack_from(">H", img, leaf + 510)[0]
        at = leaf + off + 6                             # the key's startABN
        good = struct.unpack_from(">H", img, at)[0]
        struct.pack_into(">H", img, at, good + 2)
        fs = mount(bytes(img))
        e = find(fs, "/frag")
        self.assertEqual(len(fs._all_extents(e)), 3)
        self.assertIn("could not be located", fs.stat(e)["note"])
        self.assertTrue(any("does not continue" in f
                            for f in fs.info()["findings"]))

    def test_extents_that_fall_short_of_the_size_are_noted(self):
        fs = mount(hb.build([hb.File("a", b"x" * 3000)]))
        e = find(fs, "/a")
        e["size"] = 10 * 1024
        self.assertIn("could not be located", fs.stat(e)["note"])


class Wrapper(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.inner = hp.build([hp.Dir("Top", [hp.File("a.txt", b"inside")]),
                              hp.File("root.txt", b"x" * 5000)])
        cls.image = hb.wrap(cls.inner)

    def test_the_hfsplus_volume_inside_is_opened(self):
        fs = mount(self.image)
        self.assertEqual(fs.name, "HFS+")
        self.assertEqual(fs.read_file(find(fs, "/Top/a.txt")), b"inside")
        self.assertTrue(any("HFS wrapper" in f for f in fs.info()["findings"]))

    def test_offsets_are_relative_to_the_wrapper(self):
        fs = mount(self.image)
        info = fs.stat(find(fs, "/root.txt"))
        run = info["runs"][0]
        self.assertEqual(self.image[run["offset"]:run["offset"] + 5000],
                         b"x" * 5000)
        self.assertEqual(info["slack"]["offset"], run["offset"] + 5000)

    def test_the_volume_map_counts_from_the_wrapper(self):
        from engine import volmap
        fs = mount(self.image)
        got = volmap.volume_map(fs, len(self.image))
        head = [sp for sp in got["spans"] if sp["name"] == "Volume header"][0]
        self.assertEqual(self.image[head["offset"]:head["offset"] + 2], b"H+")
        self.assertTrue(any(sp["name"] == "HFS wrapper" for sp in got["spans"]))

    def test_it_is_recognised_as_hfsplus(self):
        img = Mem(self.image)
        self.assertEqual(volume.probe_vbr(img, 0), "HFS+")
        self.assertEqual(hfs.detect(img), "HFS+")

    def test_a_larger_wrapper_block_size(self):
        fs = mount(hb.wrap(self.inner, block_size=4096))
        self.assertEqual(fs.read_file(find(fs, "/Top/a.txt")), b"inside")


if __name__ == "__main__":
    unittest.main()
