"""Files on ext volumes that no folder names (engine/fs/extlost.py), on small
built volumes. Real ones are compared with The Sleuth Kit's in
crosscheck_deleted.py."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_ext4 as build                                # noqa: E402
from engine import filesearch, timeline                        # noqa: E402
from engine.fs import extlost                                  # noqa: E402
from test_fs_ext4 import mount                                 # noqa: E402

FILE, FOLDER = build.S_IFREG | 0o644, build.S_IFDIR | 0o755
TEXT = b"what was in the file\n"


def volume():
    """An ext2 volume with a file in its root and these that nothing names:
    13 deleted with its map, 14 in use, 15 a deleted folder with 16 in it and
    a name whose number is 12's now, 17 cleared, 18 and 19 two folders that
    list each other."""
    img = build.Ext4Image(blocks=64)
    img.superblock(build.INCOMPAT_FILETYPE, 0, journal_inum=0)

    def put(num, mode, data, **more):
        block = img.alloc()
        img.write_block(block, data)
        img.set_inode(num, build.inode_bytes(
            mode, len(data), struct.pack("<15I", block, *[0] * 14), **more))

    def folder(num, entries, **more):
        put(num, FOLDER, build.dir_block(
            [(num, ".", 2), (2, "..", 2)] + entries), **more)

    gone = {"links": 0, "dtime": build.DTIME}
    folder(2, [(12, "hello.txt", 1)], links=2)
    put(12, FILE, b"hello")
    put(13, FILE, TEXT, **gone)
    put(14, FILE, b"in use")
    folder(15, [(16, "inner.txt", 1), (12, "reused.txt", 1)], **gone)
    put(16, FILE, b"inner", **gone)
    img.set_inode(17, build.inode_bytes(FILE, 0, bytes(60), **gone))
    folder(18, [(19, "b", 2)], **gone)
    folder(19, [(18, "a", 2)], **gone)
    return img.to_bytes()


class Lost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fs = mount(volume())
        cls.all = {e["path"]: e for e in filesearch.collect(cls.fs, 2)}

    def test_what_is_listed(self):
        empty = "/$OrphanFiles/" + extlost.EMPTY_NAME
        self.assertEqual(sorted(self.all), sorted([
            "/hello.txt", "/$OrphanFiles", "/$OrphanFiles/inode 13",
            "/$OrphanFiles/inode 14", "/$OrphanFiles/inode 15",
            "/$OrphanFiles/inode 15/inner.txt",
            "/$OrphanFiles/inode 15/reused.txt",
            "/$OrphanFiles/inode 18", "/$OrphanFiles/inode 18/b",
            "/$OrphanFiles/inode 18/b/a", empty, empty + "/inode 17"]))

    def test_content_and_what_is_said(self):
        e = self.all["/$OrphanFiles/inode 13"]
        self.assertTrue(e["deleted"])
        self.assertTrue(e["deleted_at"])
        self.assertEqual(self.fs.read_file(e), TEXT)
        self.assertIn("No folder names", self.fs.stat(e)["recovery"])
        self.assertEqual(self.fs.read_file(
            self.all["/$OrphanFiles/inode 15/inner.txt"]), b"inner")

    def test_one_in_use_is_not_called_deleted(self):
        e = self.all["/$OrphanFiles/inode 14"]
        self.assertFalse(e["deleted"])
        self.assertIn("in use", self.fs.stat(e)["note"])

    def test_a_number_that_is_another_files_now(self):
        e = self.all["/$OrphanFiles/inode 15/reused.txt"]
        self.assertTrue(e["name_only"] and e["deleted"])
        self.assertEqual(self.fs.read_file(e), b"")

    def test_the_folders_that_are_made_say_so(self):
        for path in ("/$OrphanFiles",
                     "/$OrphanFiles/" + extlost.EMPTY_NAME):
            self.assertIn("not on the volume",
                          self.fs.stat(self.all[path])["note"])

    def test_a_path_leads_there_on_its_own(self):
        fs = mount(volume())
        e, problem = timeline.resolve(fs, "/$OrphanFiles/inode 13")
        self.assertEqual(problem, "name")
        self.assertEqual(fs.read_file(e), TEXT)

    def test_a_folder_whose_block_is_something_else_now(self):
        data = bytearray(volume())
        at = self.fs.stat(self.all["/$OrphanFiles/inode 15"])["runs"][0][
            "offset"]
        data[at] ^= 1                   # no longer its entry for itself
        fs = mount(bytes(data))
        paths = {e["path"] for e in filesearch.collect(fs, 2)}
        self.assertNotIn("/$OrphanFiles/inode 15/inner.txt", paths)
        self.assertIn("/$OrphanFiles/inode 16", paths)

    def test_a_lost_folder_whose_block_is_a_folders_that_is_there(self):
        """What is in the block is in the folder that has it, once."""
        img = build.Ext4Image(blocks=64)
        img.superblock(build.INCOMPAT_FILETYPE, 0, journal_inum=0)
        blocks = {n: img.alloc() for n in (2, 13)}
        for num, entries in ((2, [(13, "real", 2)]), (13, [
                (14, "sub", 2), (15, "file.txt", 1)])):
            img.write_block(blocks[num], build.dir_block(
                [(num, ".", 2), (2, "..", 2)] + entries))
        blocks[14], blocks[12] = img.alloc(), blocks[13]
        img.write_block(blocks[14], build.dir_block(
            [(14, ".", 2), (13, "..", 2), (15, "again.txt", 1)]))
        for num in (2, 12, 13, 14):
            img.set_inode(num, build.inode_bytes(
                FOLDER, build.BLOCK_SIZE,
                struct.pack("<15I", blocks[num], *[0] * 14)))
        img.set_inode(15, build.inode_bytes(FILE, 0, bytes(60)))
        fs = mount(img.to_bytes())
        got = {e["path"]: e for e in filesearch.collect(fs, 2)}
        self.assertEqual(sorted(got), [
            "/$OrphanFiles", "/$OrphanFiles/inode 12", "/real",
            "/real/file.txt", "/real/sub", "/real/sub/again.txt"])
        self.assertIn("folder inode 13 now",
                      fs.stat(got["/$OrphanFiles/inode 12"])["note"])
        self.assertNotIn("note", fs.stat(got["/real"]))

    def test_what_was_found_is_kept(self):
        fs, kept = mount(volume()), []
        fs.lost_store = (lambda: None, kept.append)
        want = [e["path"] for e in filesearch.collect(fs, 2)]
        again = mount(volume())
        again.lost_store = (lambda: kept[0], self.fail)
        self.assertEqual([e["path"] for e in filesearch.collect(again, 2)],
                         want)

    def test_past_the_end_that_is_said_to_be_used(self):
        """e2fsck counts deleted inodes at the end of a table as never used."""
        image = bytearray(volume())
        struct.pack_into("<I", image, 1024 + 100, 0x10)
        for flags, there in ((extlost.INODE_ZEROED, True), (0, False)):
            struct.pack_into("<HI6xHH", image, 2 * build.BLOCK_SIZE + 16,
                             0, flags, build.INODES_PER_GROUP - 12, 0)
            fs = mount(bytes(image))
            numbers = {e["number"] for e in filesearch.collect(fs, 2)}
            self.assertEqual({13, 14, 17} <= numbers, there)

    def test_a_sound_volume_has_no_such_folder(self):
        fs = mount(build.build_ext2_legacy())
        self.assertEqual([e["path"] for e in filesearch.collect(fs, 2)],
                         ["/hello.txt"])

    def test_most_are_listed_and_the_rest_told(self):
        fs = mount(volume())
        most, extlost.MOST = extlost.MOST, 2
        try:
            fs.find_lost()
            got = fs.listdir(extlost.NODE, "/$OrphanFiles")
            self.assertEqual(len(got), 3)       # with the folder of the empty
            self.assertIn("only the first 2",
                          fs.stat({"inode": extlost.NODE})["note"])
        finally:
            extlost.MOST = most


class InTheJournal(unittest.TestCase):
    def test_a_file_whose_folder_is_not_there(self):
        image = build.build_ext4()
        first = struct.unpack_from("<I", image, build.Ext4Image.inode_offset(
            build.INO_EXTENT) + 40 + 20)[0]
        live = build.inode_bytes(FILE, 100, build.extent_area(
            [build.extent(0, 1, first)]), build.FL_EXTENTS)
        dead = build.inode_bytes(FILE, 0, build.extent_header(0, 4, 0),
                                 build.FL_EXTENTS, links=0, dtime=build.DTIME)
        fs = mount(build.with_journal(image, [
            {"blocks": [build.table_with(image, 25, live, 7)]},
            {"blocks": [build.table_with(image, 25, dead, 7)]}]))
        found = {e["name"]: e for e in filesearch.collect(fs, 2)
                 if e.get("unnamed") and e["number"] == 25}
        (name, e), = found.items()
        self.assertEqual(name, "inode 25, transaction 5")
        self.assertEqual((e["size"], e["deleted"]), (100, True))
        self.assertTrue(e["deleted_at"])
        self.assertEqual(fs.read_file(e), build.CONTENT["extent.txt"][:100])
        self.assertIn("transaction 5", fs.stat(e)["recovery"])


if __name__ == "__main__":
    unittest.main()
