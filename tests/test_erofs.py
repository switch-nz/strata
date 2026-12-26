"""EROFS, the file system of Android's system partitions (engine.fs.erofs)."""

import base64
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_erofs as build                                  # noqa: E402
from engine import leftover, volume                               # noqa: E402
from engine.fs import erofs, ntfs                                 # noqa: E402

BS = 4096


def pattern(n, seed):
    return bytes((seed + i * 7 + i // 251) & 0xFF for i in range(n))


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = bytes(data), len(data)

    def read_at(self, offset, length):
        return self.data[offset:offset + length] if offset >= 0 else b""


def opened(v):
    return ntfs.open_fs(Mem(v.finish()))


def named(fs, node=None, path="/"):
    return {e["name"]: e for e in fs.listdir(node, path)}


class Reading(unittest.TestCase):

    def test_files_folders_and_links(self):
        v = build.Volume()
        contents = {"empty": b"", "small": pattern(700, 1),
                    "whole": pattern(3 * BS, 2),
                    "ends inline": pattern(2 * BS + 900, 3)}
        for name, data in contents.items():
            v.file(name, data)
        v.file("apart", pattern(2 * BS + 5, 4), inline=False)
        v.link("link", b"small")
        v.file("pipe", b"", kind="pipe")
        sub = v.folder("Folder")
        for i in range(300):
            v.file("file number %d" % i, b"%d" % i, sub)
        v.file("inside", b"deep", v.folder("Inner", sub))
        fs = opened(v)
        got = named(fs)
        for name, data in contents.items():
            self.assertEqual(fs.read_file(got[name]), data, name)
        self.assertEqual(fs.read_file(got["apart"]), pattern(2 * BS + 5, 4))
        self.assertEqual(fs.read_range(got["apart"], BS - 3, 10),
                         pattern(2 * BS + 5, 4)[BS - 3:BS + 7])
        self.assertEqual(fs.read_file(got["link"]), b"small")
        self.assertEqual((got["pipe"]["type"], got["link"]["type"]),
                         ("fifo", "symlink"))
        e = got["small"]
        self.assertEqual((e["mode"], e["uid"], e["gid"], e["modified"]),
                         ("-rw-r--r--", 1001, 100,
                          "2023-11-14T22:13:20.500000Z"))
        inside = named(fs, got["Folder"]["inode"], "/Folder")
        self.assertEqual(len(inside), 301)
        self.assertEqual(fs.read_file(inside["file number 299"]), b"299")
        deep = named(fs, inside["Inner"]["inode"], "/Folder/Inner")
        self.assertEqual(fs.read_file(deep["inside"]), b"deep")
        self.assertEqual(deep["inside"]["path"], "/Folder/Inner/inside")
        self.assertEqual(fs.damage_texts(), [])

    def test_a_file_without_a_time_of_its_own(self):
        v = build.Volume()
        v.file("a", b"x", short=True)
        fs = opened(v)
        e = named(fs)["a"]
        self.assertEqual(e["modified"], "2020-09-13T12:26:40Z")
        self.assertIn("no time of its own", fs.stat(e)["note"])

    def test_where_the_content_is(self):
        v = build.Volume()
        data = pattern(BS + 100, 1)
        v.file("a", data)
        raw = v.finish()
        fs = ntfs.open_fs(Mem(raw))
        runs = fs.stat(named(fs)["a"])["runs"]
        self.assertEqual(b"".join(raw[r["offset"]:r["offset"] + r["used"]]
                                  for r in runs), data)
        self.assertTrue(all((r["offset"], r["offset"] + r["length"])
                            in fs.allocated_extents() for r in runs))

    def test_chunks(self):
        for wide in (False, True):
            with self.subTest(wide=wide):
                v = build.Volume()
                one, two = v.blocks(pattern(2 * BS, 1)), v.blocks(
                    pattern(2 * BS, 2))
                size = 5 * BS + 10
                v.chunks("a", size, [two, None, one], 1, wide)
                fs = opened(v)
                e = named(fs)["a"]
                self.assertEqual(
                    fs.read_file(e), pattern(2 * BS, 2) + bytes(2 * BS)
                    + pattern(2 * BS, 1)[:BS + 10])
        v = build.Volume()
        v.chunks("a", 2 * BS, [v.blocks(b"here"), (1, 50)], 0, True)
        fs = opened(v)
        e = named(fs)["a"]
        self.assertEqual(fs.read_range(e, 0, 4), b"here")
        with self.assertRaisesRegex(ValueError, "another device"):
            fs.read_file(e)

    def test_attributes(self):
        v = build.Volume()
        one = build.attribute(1, b"shared", b"by many")
        v.xattrs = one + build.attribute(6, b"selinux", b"label")
        v.file("a", b"x", xattrs=build.attributes(
            [(1, b"own", b"value"), (4, b"long", b"v" * 5000)],
            (0, len(one) // 4)))
        fs = opened(v)
        got = {a["name"]: (base64.b64decode(a["value"]), a["size"])
               for a in fs.stat(named(fs)["a"])["xattrs"]}
        self.assertEqual(got, {
            "user.shared": (b"by many", 7), "security.selinux": (b"label", 5),
            "user.own": (b"value", 5), "trusted.long": (b"v" * 4096, 5000)})


class Compressed(unittest.TestCase):
    DATA = pattern(9 * BS, 1) + b"z" * (30 * BS) + pattern(5000, 7)
    # Where the pieces of it start: never two in one block, and one that takes
    # more than a block goes past the whole of the next.
    CUTS = [0, 2 * BS + 900, 4 * BS + 5, 6 * BS, 9 * BS, 25 * BS + 9, 39 * BS]

    def check(self, v, data, codec=None):
        fs = opened(v)
        e = named(fs)["a"]
        self.assertEqual(fs.read_file(e), data)
        for at, n in ((0, 10), (BS - 101, 3), (8 * BS, 3 * BS),
                      (len(data) - 5, 50), (len(data), 5)):
            self.assertEqual(fs.read_range(e, at, n), data[at:at + n])
        info = fs.stat(e)
        if codec:
            self.assertEqual(info["compression"]["codec"], codec)
        self.assertEqual(fs.damage_texts(), [])
        return fs, info

    def test_every_method_and_index(self):
        for method, codec in enumerate(("LZ4", "MicroLZMA", "DEFLATE",
                                        "Zstandard")):
            for form in ({"short": False}, {}, {"dense": True}):
                with self.subTest(method=method, **form):
                    v = build.Volume()
                    v.packed("a", self.DATA, self.CUTS, method, big=True,
                             **form)
                    self.check(v, self.DATA, codec)

    def test_pieces_of_one_block(self):
        cuts = [0, BS + 1000, 2 * BS + 50, 3 * BS, 4 * BS, 5 * BS,
                6 * BS, 7 * BS, 8 * BS, 9 * BS, 39 * BS, 40 * BS]
        for form in ({"short": False}, {}, {"dense": True}):
            with self.subTest(**form):
                v = build.Volume()
                v.packed("a", self.DATA, cuts, 2, **form)
                self.check(v, self.DATA, "DEFLATE")

    def test_blocks_that_are_not_compressed(self):
        data = pattern(5 * BS, 3)
        cuts = [0, BS + 96, 2 * BS + 96, 3 * BS + 96, 4 * BS + 90]
        for turned in (False, True):
            with self.subTest(turned=turned):
                v = build.Volume()
                rows = v.pieces(data[:cuts[1]], [0], 2)
                for a, b in zip(cuts[1:], cuts[2:] + [len(data)]):
                    part = data[a:b]
                    if turned:
                        part = bytearray(BS)
                        for i, c in enumerate(data[a:b]):
                            part[(a + i) % BS] = c
                    rows.append((a, 0, v.blocks(bytes(part)), 1))
                v.pieces = lambda *_: rows
                v.packed("a", data, cuts, 2, turned=turned)
                self.check(v, data)

    def test_the_end_beside_the_index(self):
        for form in ({"short": False}, {}, {"dense": True}):
            with self.subTest(**form):
                v = build.Volume()
                v.packed("a", self.DATA + b"end" * 700, self.CUTS[:-1]
                         + [40 * BS + 50], 2, big=True, inline_end=True,
                         **form)
                self.check(v, self.DATA + b"end" * 700)

    def test_ends_in_the_hidden_file(self):
        for form in ({"short": False}, {}):
            with self.subTest(**form):
                v = build.Volume(incompat=0x21)
                v.file("first", b"1")    # number 0 would mean no hidden file
                end, whole = b"the end" * 300, pattern(900, 9)
                v.hidden = v.file(".hidden", b"other" * 9 + end + whole)
                del v.root[b".hidden"]
                cuts = self.CUTS + [40 * BS + 904]
                v.packed("a", self.DATA + end, cuts, 2, big=True,
                         hidden_end=45, **form)
                v.in_hidden("b", 900, 45 + len(end))
                fs, info = self.check(v, self.DATA + end)
                self.assertIn("hidden file", info["compression"]
                              ["findings"][0])
                self.assertEqual(fs.read_file(named(fs)["b"]), whole)

    def test_damage_is_refused_and_said(self):
        v = build.Volume()
        v.packed("a", self.DATA, self.CUTS, 2, big=True)
        raw = bytearray(v.finish())
        fs = ntfs.open_fs(Mem(raw))
        e = named(fs)["a"]
        ino = fs.inode(e["inode"])
        x = fs._extents(ino)[2]
        broken = bytearray(raw)
        broken[x.place:x.place + x.size] = b"\xFF" * x.size
        fs = ntfs.open_fs(Mem(broken))
        self.assertEqual(fs.read_range(e, 0, 10), self.DATA[:10])
        with self.assertRaisesRegex(ValueError, "cannot be unpacked"):
            fs.read_range(e, x.at, 10)
        broken = bytearray(raw)
        head = -(-ino.end // 8) * 8 + 8
        broken[head + 24:head + 32] = b"\xFF" * 8
        fs = ntfs.open_fs(Mem(broken))
        with self.assertRaises(ValueError):
            fs.read_file(e)
        self.assertTrue(fs.damage_texts())
        self.assertTrue(any(r.get("unknown") for r in fs.stat(e)["runs"]))


class Volumes(unittest.TestCase):

    def test_the_volume_on_a_disk(self):
        v = build.Volume(label=b"system")
        v.file("a", b"x")
        raw = v.finish()
        part = volume.scan(Mem(raw))["partitions"][0]
        self.assertEqual((part["detected"], part["label"]),
                         ("EROFS", "system"))
        self.assertEqual(leftover.measure(Mem(raw)), len(raw))
        info = ntfs.open_fs(Mem(raw)).info()
        self.assertEqual((info["type"], info["created"]),
                         ("EROFS", "2020-09-13T12:26:40Z"))

    def test_a_mark_of_ext_in_the_identifier(self):
        v = build.Volume()
        v.file("a", b"x")
        raw = bytearray(v.finish())
        raw[1024 + 56:1024 + 58] = b"\x53\xEF"
        raw = build.seal(raw)
        self.assertEqual(volume.probe_vbr(Mem(raw), 0), "EROFS")
        self.assertIsInstance(ntfs.open_fs(Mem(raw)), erofs.ErofsFS)

    def test_features_that_are_not_known(self):
        raw = build.Volume(incompat=0x81).finish()
        with self.assertRaisesRegex(ValueError, "0x80"):
            ntfs.open_fs(Mem(raw))

    def test_damage(self):
        v = build.Volume()
        v.file("a", b"x")
        sub = v.folder("sub")
        v.file("b", b"y", sub)
        whole = v.finish()
        raw = bytearray(whole)
        raw[1024 + 70] ^= 1
        fs = ntfs.open_fs(Mem(raw))
        self.assertIn("checksum", fs.damage_texts()[0])
        inside = fs.inode(named(fs)["sub"]["inode"])
        raw = bytearray(whole)
        at = inside.data * BS
        struct.pack_into("<H", raw, at + 8, 13)
        fs = ntfs.open_fs(Mem(raw))
        self.assertEqual(fs.listdir(inside.num, "/sub"), [])
        self.assertTrue(fs.damage_texts())
        raw = bytearray(whole)
        raw[inside.offset:inside.offset + 64] = bytes(64)
        fs = ntfs.open_fs(Mem(raw))
        self.assertIsNone(named(fs)["sub"]["mode"])
        self.assertTrue(fs.damage_texts())


if __name__ == "__main__":
    unittest.main()
