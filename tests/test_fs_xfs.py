"""Unit tests for the XFS reader (engine.fs.xfs), fed synthetic images from
imagebuild_xfs. Real volumes are checked against Linux in
crosscheck_knownlinux.py."""

import base64
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_xfs as build                                    # noqa: E402
from engine import volume                                         # noqa: E402
from engine.ewf import OffsetReader                               # noqa: E402
from engine.fs import xfs                                         # noqa: E402
from engine.fs.ntfs import open_fs                                # noqa: E402
from test_fs_ext4 import MemImage                                 # noqa: E402


def mount(data):
    return open_fs(OffsetReader(MemImage(data), 0, len(data)))


def named(fs, node=None, path="/"):
    return {e["name"]: e for e in fs.listdir(node, path)}


class Reads(unittest.TestCase):
    # Version 5, version 4, and version 4 with no types in its folders.
    FORMS = [{}, {"v5": False}, {"v5": False, "ftype": False}]

    def each(self):
        return [(mount(build.build(**form)), form) for form in self.FORMS]

    def test_recognised(self):
        for fs, form in self.each():
            self.assertIsInstance(fs, xfs.XfsFS)
            info = fs.info()
            self.assertEqual((info["label"], info["uuid"], info["version"]), (
                "strata-xfs", build.UUID.hex(), 5 if form.get("v5", True)
                else 4))
            part = volume.scan(fs.source)["partitions"][0]
            self.assertEqual((part["detected"], part["label"]),
                             ("XFS", "strata-xfs"))
            self.assertNotIn("note", part)

    def test_content_of_every_mapping(self):
        for fs, _ in self.each():
            root = named(fs)
            for name, key in (("plain.bin", "plain"), ("tree.bin", "tree"),
                              ("set-aside.bin", "aside")):
                want = build.CONTENT[key]
                e = root[name]
                self.assertEqual((e["size"], e["type"]), (len(want), "file"))
                self.assertEqual(fs.read_file(e), want)
                self.assertEqual(fs.read_range(e, 1000, 1500),
                                 want[1000:2500])
                self.assertEqual(fs.read_file(e, 10), want[:10])

    def test_positions(self):
        for fs, _ in self.each():
            st = fs.stat(named(fs)["plain.bin"])
            self.assertEqual(
                [(r["block"], r["blocks"], r["sparse"]) for r in st["runs"]],
                [(10, 2, False), (105, 1, False)])
            self.assertEqual(st["slack"], {
                "offset": 105 * 1024 + 1000, "length": 24})
            st = fs.stat(named(fs)["set-aside.bin"])
            self.assertEqual([r["initialised"] for r in st["runs"]],
                             [True, False])
            self.assertIn("never written", st["note"])

    def test_links(self):
        for fs, _ in self.each():
            root = named(fs)
            self.assertEqual(fs.read_file(root["link"]), b"plain.bin")
            self.assertEqual(fs.read_file(root["far-link"]),
                             build.FAR.encode())
            self.assertEqual(root["link"]["type"], "symlink")

    def test_owner_mode_and_times(self):
        for fs, form in self.each():
            e = named(fs)["plain.bin"]
            self.assertEqual((e["uid"], e["gid"], e["mode"], e["links"]),
                             (70000, 1000, "-rw-r--r--", 1))
            want = "2023-11-14T22:13:20.123456Z"
            self.assertEqual((e["modified"], e["accessed"], e["changed"]),
                             (want,) * 3)
            self.assertEqual(e["created"],
                             want if form.get("v5", True) else None)

    def test_attributes(self):
        for fs, _ in self.each():
            got = {a["name"]: base64.b64decode(a["value"])
                   for a in fs.stat(named(fs)["plain.bin"])["xattrs"]}
            self.assertEqual(got, {"user.comment": b"hello",
                                   "security.selinux": b"ctx"})
        for v5 in (True, False):
            image, value = build.with_attributes(v5)
            fs = mount(image)
            got = {a["name"]: base64.b64decode(a["value"])
                   for a in fs.stat(named(fs)["plain.bin"])["xattrs"]}
            self.assertEqual(got, {"user.near": b"inside",
                                   "trusted.far": value})

    def test_folder_with_an_index(self):
        for fs, _ in self.each():
            large = named(fs)["large"]
            got = named(fs, large["inode"], "/large")
            self.assertEqual(list(got), ["one.txt"])
            self.assertEqual(got["one.txt"]["path"], "/large/one.txt")
            self.assertEqual(fs.read_file(got["one.txt"]),
                             build.CONTENT["one"])

    def test_deleted_names(self):
        for fs, form in self.each():
            got = named(fs, named(fs)["folder"]["inode"], "/folder")
            # moved.txt is kept.txt now: a rename, not a deletion.
            self.assertEqual(set(got), {"kept.txt", "gone.txt", "taken.txt"})
            self.assertFalse(got["kept.txt"]["deleted"])
            gone = got["gone.txt"]
            self.assertTrue(gone["deleted"])
            self.assertEqual(gone["type"], "" if form.get("ftype") is False
                             else "file")
            self.assertEqual(gone["deleted_at"],
                             "2023-11-14T22:21:40.123456Z")
            self.assertEqual(gone["size"], 2048)
            self.assertEqual(fs.read_file(gone)[:1300],
                             build.CONTENT["gone"])
            self.assertIn("ended somewhere in the last",
                          fs.stat(gone)["recovery"])
            # Its inode is another file's now, which must not be opened.
            taken = got["taken.txt"]
            self.assertTrue(taken["deleted"])
            self.assertLess(taken["inode"], 0)
            self.assertEqual((taken["size"], fs.read_file(taken)), (0, b""))
            self.assertIn("Only the name", fs.stat(taken)["recovery"])
            self.assertEqual(fs.listdir(taken["inode"]), [])

    def test_allocated_extents(self):
        for fs, _ in self.each():
            got = fs.allocated_extents()
            self.assertIn((10 * 1024, 12 * 1024), got)
            self.assertNotIn(19 * 1024, [a for a, _ in got])


class SmallFolders(unittest.TestCase):
    """Names deleted from a folder that is kept in its inode."""

    def small(self, *args, **kw):
        fs = mount(build.with_history(*args, **kw))
        return fs, named(fs, named(fs)["small"]["inode"], "/small")

    def test_from_the_log(self):
        for v5 in (True, False):
            with self.subTest(v5=v5):
                fs, got = self.small(v5)
                self.assertEqual(
                    {n for n, e in got.items() if not e["deleted"]},
                    {"final.txt", "new.txt"})
                # draft.txt is final.txt now: a rename, not a deletion.
                self.assertEqual({n for n, e in got.items() if e["deleted"]},
                                 {"report.txt", "old.txt", "tail.txt"})
                e = got["report.txt"]
                self.assertEqual(
                    (e["size"], e["uid"], e["mode"], e["modified"],
                     e["deleted_at"], e["number"]),
                    (1300, 70000, "-rw-r--r--", "2023-11-14T22:13:20.123456Z",
                     "2023-11-14T22:14:20.123456Z", build.REPORT))
                self.assertEqual(fs.read_file(e), build.text("re", 1300))
                self.assertIn("in the volume's log",
                              fs.stat(e)["recovery"])
                self.assertNotIn("another", fs.stat(e)["recovery"])

    def test_inode_that_is_another_files_now(self):
        for v5 in (True, False):
            fs, got = self.small(v5)
            self.assertEqual(fs.read_file(got["old.txt"]),
                             build.text("ol", 1200))
            # When it went is not in the log, only that it had gone.
            self.assertIsNone(got["old.txt"]["deleted_at"])
            self.assertEqual(fs.read_file(got["new.txt"]),
                             build.CONTENT["one"])
            self.assertNotEqual(got["old.txt"]["id"], got["new.txt"]["id"])

    def test_behind_the_end_of_the_folder(self):
        for v5 in (True, False):
            fs, got = self.small(v5, logged=False)
            self.assertEqual(set(got), {"final.txt", "new.txt", "tail.txt"})
            e = got["tail.txt"]
            self.assertEqual((e["deleted"], e["number"]),
                             (True, build.INO["gone"]))
            self.assertEqual(fs.read_file(e)[:1300], build.CONTENT["gone"])

    def test_what_an_earlier_folder_left_is_not_this_ones(self):
        for v5 in (True, False):
            _, got = self.small(v5, before=True)
            self.assertIn("report.txt", got)
            self.assertNotIn("tail.txt", got)

    def test_a_block_list_that_is_not_known(self):
        fs, got = self.small()
        ino = fs.inode(got["report.txt"]["inode"])
        ino.known = False
        self.assertNotIn("runs", fs.stat(got["report.txt"]))
        self.assertIn("not known", fs.stat(got["report.txt"])["recovery"])
        with self.assertRaises(ValueError):
            fs.read_file(got["report.txt"])

    def test_records_of_an_earlier_volume(self):
        image = bytearray(build.with_history())
        image[32] ^= 1                  # formatted again, the log not cleared
        fs = mount(bytes(image))
        self.assertEqual(fs.gone.names, {})


class LogReplay(unittest.TestCase):
    def same(self, fs, want):
        """Every file reads as it does with the changes in place."""
        def walk(fs, node=None, path="/"):
            for e in fs.listdir(node, path):
                yield e["path"], (e["type"], e["size"], e["uid"], e["deleted"],
                                  fs.read_file(e))
                if e["is_dir"]:
                    yield from walk(fs, e["inode"], e["path"])
        self.assertEqual(dict(walk(fs)), dict(walk(want)))

    def test_changes_that_are_only_in_the_log(self):
        for v5 in (True, False):
            for start in (0, 5, 29):        # the last goes round the end
                with self.subTest(v5=v5, start=start):
                    image, after = build.needs_replay(v5, start)
                    fs = mount(image)
                    self.assertIs(fs.info()["clean"], False)
                    self.assertEqual(
                        fs.replayed["transactions"], 3)
                    self.assertFalse(fs.replayed["damaged"])
                    self.same(fs, mount(after))
                    self.assertIn("new1.txt", named(
                        fs, named(fs)["folder"]["inode"]))
                    self.assertEqual(fs.disk.read_at(0, len(image)), image)
                    note = volume.scan(fs.disk)["partitions"][0]["note"]
                    self.assertIn("replayed the log in memory", note)

    def test_a_last_record_that_was_not_all_written(self):
        for v5 in (True, False):
            image, after = build.needs_replay(v5, torn=True)
            fs = mount(image)
            self.assertEqual(fs.replayed["transactions"], 3)
            self.same(fs, mount(after))

    def test_nothing_to_replay(self):
        fs = mount(build.build(clean=False))
        self.assertIs(fs.info()["clean"], False)
        note = volume.scan(fs.disk)["partitions"][0]["note"]
        self.assertIn("no change waiting", note)

    def test_a_log_that_cannot_be_read(self):
        image, _ = build.needs_replay()
        image = bytearray(image)
        at = build.Image().at(build.LOG)
        for n in range(1, build.LOG_SECTORS):
            image[at + n * 512 + 8] ^= 0xFF
        fs = mount(bytes(image))
        self.assertIsNone(fs.replayed)
        note = volume.scan(fs.disk)["partitions"][0]["note"]
        self.assertIn("could not read", note)

    def test_a_volume_whose_record_gives_no_length_for_the_log(self):
        for clean in (True, False):
            image = bytearray(build.build(clean=clean))
            struct.pack_into(">I", image, 96, 0)
            fs = mount(bytes(image))
            self.assertIn("tree.bin", named(fs))
            self.assertIsNot(fs.info()["clean"], True)


class Damaged(unittest.TestCase):
    def test_sizes_that_do_not_agree(self):
        for at, fmt, value in ((4, ">I", 3000), (84, ">I", 0),
                               (104, ">H", 300), (124, ">B", 40),
                               (192, ">B", 9), (100, ">H", 0x2003)):
            with self.subTest(at):
                image = bytearray(build.build())
                struct.pack_into(fmt, image, at, value)
                with self.assertRaises(ValueError):
                    xfs.XfsFS(MemImage(bytes(image)))

    def test_a_map_that_points_at_itself(self):
        image = build.Image()
        image.data = bytearray(build.build())
        me = build.fsb(1, 8)
        image.put(me, image.map_block(1, []))
        struct.pack_into(">H", image.data, image.at(me) + 6, 5)
        for i in range(5):
            struct.pack_into(">Q", image.data, image.at(me) + 72
                             + (1024 - 72) // 16 * 8 + i * 8, me)
        fs = mount(bytes(image.data))
        with self.assertRaisesRegex(ValueError, "cannot be told"):
            fs.read_file(named(fs)["tree.bin"])

    def test_every_truncation_answers(self):
        whole = build.build()
        for size in range(0, len(whole), 3001):
            fs = None
            try:
                fs = xfs.XfsFS(MemImage(whole[:size]))
            except ValueError:
                continue
            for e in fs.listdir():
                fs.stat(e)
                if e["inode"] > 0 or e["deleted"] or e["is_dir"]:
                    try:
                        fs.read_file(e)
                    except ValueError:  # its map is not there
                        pass
                else:                   # only its name is there
                    self.assertRaises(ValueError, fs.read_file, e)
                    self.assertRaises(ValueError, fs.read_range, e, 0, 9)


if __name__ == "__main__":
    unittest.main()
