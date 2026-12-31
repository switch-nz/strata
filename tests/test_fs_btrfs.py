"""Unit tests for the Btrfs reader (engine.fs.btrfs), fed a synthetic image
from imagebuild_btrfs. Real volumes are checked against Linux in
crosscheck_knownlinux.py."""

import base64
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_btrfs as build                                  # noqa: E402
from engine import volume                                         # noqa: E402
from engine.ewf import OffsetReader                               # noqa: E402
from engine.fs import btrfs                                       # noqa: E402
from engine.fs.ntfs import open_fs                                # noqa: E402
from engine.fs.xxhash import xxh64                                # noqa: E402
from test_fs_ext4 import MemImage                                 # noqa: E402


def mount(data):
    return open_fs(OffsetReader(MemImage(data), 0, len(data)))


def named(fs, node=None, path="/"):
    return {e["name"]: e for e in fs.listdir(node, path)}


class Reads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = build.build()
        cls.fs = mount(cls.image)
        cls.root = named(cls.fs)

    def test_recognised(self):
        self.assertIsInstance(self.fs, btrfs.BtrfsFS)
        info = self.fs.info()
        self.assertEqual((info["label"], info["uuid"], info["clean"]),
                         ("strata-btrfs", build.FSID.hex(), True))
        self.assertEqual(info["profiles"], {
            "data": ["single"], "metadata": ["DUP"], "system": ["single"]})
        self.assertEqual((info["subvolumes"], info["damaged_blocks"]), (3, 0))
        part = volume.scan(self.fs.source)["partitions"][0]
        self.assertEqual((part["detected"], part["label"]),
                         ("Btrfs", "strata-btrfs"))
        self.assertFalse(part.get("note"))

    def test_content(self):
        for name, key in (
                ("plain.bin", "plain"), ("inline.txt", "inline"),
                ("set-aside.bin", "aside"), ("zlib.bin", "zlib"),
                ("lzo.bin", "lzo"), ("zstd.bin", "zstd"),
                ("zlib-inline.txt", "zinline")):
            with self.subTest(name):
                e, want = self.root[name], build.CONTENT[key]
                self.assertEqual((e["type"], e["size"]), ("file", len(want)))
                self.assertEqual(self.fs.read_file(e), want)
                self.assertEqual(self.fs.read_file(e, 10), want[:10])
                for at, n in ((0, 1), (100, 5000), (8000, 9000), (12000, 600),
                              (len(want) - 3, 100), (len(want), 5)):
                    self.assertEqual(self.fs.read_range(e, at, n),
                                     want[at:at + n])
        self.assertEqual(self.fs.read_file(self.root["link"]), b"plain.bin")
        self.assertEqual(self.root["link"]["type"], "symlink")

    def test_positions(self):
        st = self.fs.stat(self.root["plain.bin"])
        start = build.DATA[3][0]
        self.assertEqual(
            [(r["offset"] - start, r["length"], r["used"], r["sparse"])
             for r in st["runs"]],
            [(0x3000, 8192, 8192, False), (-start, 8192, 8192, True),
             (0x5000, 4096, 3000, False)])
        self.assertEqual(st["slack"], {"offset": start + 0x5000 + 3000,
                                       "length": 1096})
        st = self.fs.stat(self.root["set-aside.bin"])
        self.assertEqual([r["initialised"] for r in st["runs"]],
                         [True, False])
        st = self.fs.stat(self.root["zlib.bin"])
        self.assertTrue(st["runs_compressed"])
        self.assertNotIn("slack", st)
        self.assertEqual([r.get("compression") for r in st["runs"]],
                         ["zlib", None, "zlib"])
        self.assertEqual(self.fs.stat(self.root["inline.txt"])["mapping"],
                         "inline")

    def test_owner_mode_times_and_attributes(self):
        e = self.root["plain.bin"]
        self.assertEqual((e["uid"], e["gid"], e["mode"], e["links"]),
                         (70000, 1000, "-rw-r--r--", 1))
        for key in ("created", "modified", "accessed", "changed"):
            self.assertEqual(e[key], "2023-11-14T22:13:20.123456Z")
        got = {a["name"]: base64.b64decode(a["value"])
               for a in self.fs.stat(e)["xattrs"]}
        self.assertEqual(got, {"user.comment": b"hello",
                               "security.selinux": b"ctx"})

    def test_subvolumes_and_snapshots(self):
        want = build.CONTENT["in"]
        nodes = set()
        for name in ("volume", "snapshot"):
            e = self.root[name]
            self.assertTrue(e["is_dir"])
            inside = named(self.fs, e["inode"], "/" + name)
            self.assertEqual(set(inside), {"in.txt", "nested"})
            got = inside["in.txt"]
            self.assertEqual((got["number"], got["path"]),
                             (257, "/%s/in.txt" % name))
            self.assertEqual(self.fs.read_file(got), want)
            # A bare node is enough: what the app keeps of a tagged file.
            self.assertEqual(self.fs.read_file(
                {"inode": got["inode"]}), want)
            nodes |= {e["inode"], got["inode"]}
            nested = inside["nested"]
            self.assertEqual(nested["inode"] > 0, name == "volume")
            self.assertEqual(self.fs.listdir(nested["inode"]), [])
        self.assertEqual(len(nodes), 4)
        self.assertLess(max(nodes), 1 << 53)
        self.assertIn("snapshot", self.fs.stat(nested)["recovery"])

    def test_deleted_files(self):
        gone = {n: e for n, e in self.root.items() if e["deleted"]}
        self.assertEqual(set(gone), {"gone.bin", "reused.bin", "gone-folder",
                                     "old-volume"})
        e = gone["gone.bin"]
        self.assertEqual((e["size"], e["mode"], e["number"]),
                         (7000, "-rw-r--r--", 300))
        self.assertEqual(self.fs.read_file(e), build.CONTENT["gone"])
        st = self.fs.stat(e)
        self.assertIn("No other file has its space", st["recovery"])
        self.assertNotIn("blocks_reused", st)
        st = self.fs.stat(gone["reused.bin"])
        self.assertEqual(st["blocks_reused"], 1)
        self.assertIn("given to other files", st["recovery"])
        self.assertIn("is not shown", st["recovery"])
        for e in (gone["reused.bin"], {"inode": gone["reused.bin"]["inode"]}):
            with self.assertRaisesRegex(ValueError, "belongs to other files"):
                self.fs.read_file(e)

    def test_deleted_folders(self):
        inner = named(self.fs, self.root["gone-folder"]["inode"],
                      "/gone-folder")
        self.assertEqual(list(inner), ["inner.txt"])
        e = inner["inner.txt"]
        self.assertTrue(e["deleted"])
        self.assertEqual(self.fs.read_file(e), build.CONTENT["inner"])
        self.assertEqual([a["name"] for a in self.fs.stat(e)["xattrs"]],
                         ["user.note"])
        old = named(self.fs, self.root["old-volume"]["inode"], "/old-volume")
        self.assertEqual(self.fs.read_file(old["old.txt"]),
                         build.CONTENT["old"])

    def test_allocated_extents(self):
        got = self.fs.allocated_extents()
        start = build.DATA[3][0]
        self.assertIn((start + 0x3000, start + 0x5000), got)
        self.assertNotIn(start, [a for a, _ in got])     # gone.bin's

    def test_other_checksums(self):
        for csum in (1, 2, 3):
            fs = mount(build.build(csum))
            self.assertEqual(set(named(fs)), set(self.root))
            self.assertEqual(fs.info()["damaged_blocks"], 0)

    def test_xxh64(self):
        # From the reference implementation (python-xxhash).
        for text, want in ((b"", 0xEF46DB3751D8E999),
                           (b"abc", 0x44BC2CF5AD770999),
                           (bytes(range(47)), 0x0D9883A03E7BFBB8)):
            self.assertEqual(xxh64(text), want)

    def test_notes(self):
        fs = mount(build.build(devices=3, log=0x1100000))
        note = volume.scan(fs.source)["partitions"][0]["note"]
        self.assertIn("3 devices", note)
        self.assertIn("log that Strata could not read", note)
        self.assertIs(fs.info()["clean"], False)
        self.assertEqual(set(named(fs)), set(self.root))


class LogReplay(unittest.TestCase):
    def test_changes_that_are_only_in_the_log(self):
        fs = mount(build.build(log="changes"))
        self.assertIs(fs.info()["clean"], False)
        self.assertEqual(fs.replayed["subvolumes"], 1)
        note = volume.scan(fs.source)["partitions"][0]["note"]
        self.assertIn("replayed the log in memory", note)
        was, now = named(mount(build.build())), named(fs)
        self.assertEqual(set(was) ^ set(now), {
            "inline.txt", "renamed.txt", "fresh.txt"})
        c = build.CONTENT
        self.assertEqual(fs.read_file(now["fresh.txt"]), c["new"])
        self.assertEqual(fs.read_file(now["renamed.txt"]), c["inline"])
        self.assertEqual(now["renamed.txt"]["links"], 1)
        e = now["plain.bin"]
        self.assertEqual(fs.read_file(e), c["plain"][:4096] + b"\x4D" * 4096
                         + c["plain"][8192:])
        self.assertEqual([base64.b64decode(a["value"])
                          for a in fs.stat(e)["xattrs"]], [b"changed"])
        e = now["set-aside.bin"]
        self.assertEqual((e["size"], e["mode"]), (4096, "-rw-------"))
        self.assertEqual(fs.read_file(e), c["aside"][:4096])
        self.assertEqual(len(fs.stat(e)["runs"]), 1)
        # Its items are still in the tree the log has not been written to.
        e = now["zstd.bin"]
        self.assertTrue(e["deleted"])
        self.assertEqual(fs.read_file(e), c["zstd"])


class Damaged(unittest.TestCase):
    def test_the_second_copy_is_used(self):
        image = bytearray(build.build())
        first, size = build.META[3][0], build.META[1]
        image[first:first + size] = bytes(size)
        fs = mount(bytes(image))
        self.assertEqual(fs.read_file(named(fs)["zlib.bin"]),
                         build.CONTENT["zlib"])
        self.assertEqual(fs.info()["damaged_blocks"], 0)

    def test_a_block_with_a_wrong_checksum_is_not_used(self):
        image = bytearray(build.build())
        for start in build.META[3]:
            for at in range(start, start + build.META[1], build.BLOCK):
                if image[at + 32:at + 48] == build.FSID and struct.unpack_from(
                        "<Q", image, at + 88)[0] == 270:
                    image[at + 4000] ^= 1
        fs = mount(bytes(image))
        self.assertEqual(fs.listdir(named(fs)["volume"]["inode"]), [])
        self.assertGreater(fs.info()["damaged_blocks"], 0)

    def test_content_on_another_device(self):
        img = build.Image()
        plain = build.build(devices=2)
        # The data chunk's one stripe is said to be on device 2.
        img.data = bytearray(plain)
        for at in range(build.SYSTEM[3][0], build.SYSTEM[3][0] + 0x1000):
            if plain[at:at + 16] == struct.pack("<QQ", 1, build.DATA[3][0]):
                struct.pack_into("<Q", img.data, at, 2)
        block = bytearray(img.data[build.SYSTEM[3][0]:][:build.BLOCK])
        img.put(build.SYSTEM[0], img.sum(block))
        fs = mount(bytes(img.data))
        root = named(fs)
        self.assertEqual(fs.read_file(root["inline.txt"]),
                         build.CONTENT["inline"])
        with self.assertRaisesRegex(ValueError, "not on this device"):
            fs.read_file(root["plain.bin"])
        self.assertIn("not on this device", fs.stat(root["plain.bin"])["note"])

    def test_damaged_compressed_content(self):
        image = bytearray(build.build())
        fs = mount(bytes(image))
        for name in ("zlib.bin", "lzo.bin", "zstd.bin"):
            at = fs.stat(named(fs)[name])["runs"][0]["offset"]
            image[at:at + 16] = b"\xff" * 16
        fs = mount(bytes(image))
        for name in ("zlib.bin", "lzo.bin", "zstd.bin"):
            with self.subTest(name), self.assertRaises(ValueError):
                fs.read_file(named(fs)[name])

    def test_an_implausible_length_of_content_kept_inside_an_item(self):
        fs = mount(build.build())
        raw = struct.pack("<QQBBHB", 1, 1 << 63, 1, 0, 0, 0) + b"x" * 32
        with self.assertRaisesRegex(ValueError, "implausible"):
            fs._unpack(btrfs.Extent(0, raw))

    def test_a_chunk_of_a_missing_device_without_end(self):
        fs = mount(build.build())
        kind = fs._chunks[build.META[0]][1]
        fs._chunks[1 << 50] = (1 << 60, kind, [(99, 0)])
        fs._starts.append(1 << 50)
        self.assertFalse(fs.gone.whole)

    def test_unreadable_blocks_are_never_empty_files(self):
        """Each block of the trees in turn, and the items of a file in two
        blocks, which these small trees do not have."""
        image = build.build()
        fs, asked = mount(image), set()
        real = fs._versions
        fs._versions = lambda at, n: asked.add(at) or real(at, n)
        good = {e["name"]: fs.read_file(e) for e in fs.listdir()
                if not e["is_dir"] and not e["deleted"]}
        for bad in sorted(asked):
            fs = mount(image)
            real = fs._versions
            fs._cache.clear()
            fs._versions = lambda at, n: () if at == bad else real(at, n)
            for e in fs.listdir():
                if e["is_dir"] or e["deleted"]:
                    continue
                fs.stat(e)
                try:
                    self.assertEqual(fs.read_file(e), good[e["name"]])
                except ValueError:
                    pass
        fs = mount(image)
        stored = fs.stored

        def half(tree, num, first, last=None, unread=None):
            got = list(stored(tree, num, first, last, unread))
            if first == btrfs.EXTENT_DATA and unread is not None:
                unread.append(1)
                return got[:-1]
            return got
        fs.stored = half
        plain = named(fs)["plain.bin"]
        with self.assertRaisesRegex(ValueError, "cannot be told"):
            fs.read_file(plain)
        self.assertIn("cannot be read", fs.stat(plain)["note"])

    def test_content_that_does_not_match_its_checksum(self):
        for csum in range(4):
            image = bytearray(build.build(csum))
            root = named(mount(bytes(image)))
            at = mount(bytes(image)).stat(root["plain.bin"])["runs"][-1][
                "offset"]
            image[at + 50] ^= 1
            fs = mount(bytes(image))
            for name in ("zstd.bin", "set-aside.bin"):
                self.assertEqual(len(fs.read_file(root[name])),
                                 root[name]["size"])
            fs.read_range(root["plain.bin"], 0, 5000)
            self.assertEqual(fs.damage_texts(), [])
            want = bytearray(build.CONTENT["plain"])
            want[16384 + 50] ^= 1
            self.assertEqual(fs.read_range(root["plain.bin"], 16400, 100),
                             bytes(want[16400:16500]))
            self.assertEqual(fs.read_file(root["plain.bin"]), bytes(want))
            text, = fs.damage_texts()
            self.assertIn("does not match it in any copy", text)
            self.assertIn("/plain.bin from offset 16384.", text)
            self.assertEqual(len(fs.damage.of(root["plain.bin"]["id"])), 1)
            self.assertEqual(fs.damage.of(root["zstd.bin"]["id"]), [])

    def test_a_name_without_a_record_is_refused(self):
        fs = mount(build.build())
        with self.assertRaisesRegex(ValueError, "record of the file itself"):
            fs.read_file({"inode": -300, "is_dir": False, "deleted": False})
        self.assertEqual(fs.read_file(
            {"inode": -300, "is_dir": False, "deleted": True}), b"")

    def test_every_truncation_answers(self):
        whole = build.build()
        for size in range(0, len(whole), 30011):
            try:
                fs = btrfs.BtrfsFS(MemImage(whole[:size]))
            except ValueError:
                continue
            for e in fs.listdir():
                try:
                    fs.stat(e)
                    fs.read_file(e)
                except ValueError:
                    pass


if __name__ == "__main__":
    unittest.main()
