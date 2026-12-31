"""Deleted files on HFS+ (engine/fs/hfsgone.py), on built volumes whose journal
holds the catalog as it was before. crosscheck_macos.py deletes files on real
ones."""

import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_hfsplus as hb                               # noqa: E402
from engine import filesearch                                 # noqa: E402
from engine.fs import hfsgone, hfsplus                        # noqa: E402
from test_hfsplus_fragmented import open_fs                   # noqa: E402

BLOCK = 4096
TEXT = b"the later file".ljust(5000, b".")


def entries(before, journal=b""):
    """The volume before or after. What took the deleted file's place has its
    size, so everything lies where it did."""
    name, cnid = ("gone.txt", 901) if before else ("later.txt", 911)
    more = [hb.Dir("Old", [hb.File("in it.txt", b"i" * 10, cnid=903),
                           hb.Dir("Under", [], cnid=904)], cnid=902),
            hb.File("was.txt", b"", cnid=30, xattrs={})] if before else [
        hb.File("in place", b"i" * 10, cnid=912),
        hb.File("is.txt", b"", cnid=30)]
    return [hb.File(".journal_info_block", bytes(BLOCK), cnid=17),
            hb.File(".journal", journal.ljust(16 * BLOCK, b"\0"), cnid=16),
            hb.Dir("Docs", [hb.File("kept.txt", b"kept", cnid=21),
                            hb.File(name, TEXT, cnid=cnid)], cnid=20)] + more


def volume(journal=None, flags=1):
    """The volume after, with catalog blocks from before in its journal."""
    first = hb.build(entries(True))
    fork = open_fs(first).catalog_fork.extents
    old = b"".join(first[s * BLOCK:(s + c) * BLOCK] for s, c in fork)
    data = bytearray(hb.build(entries(False, old if journal is None
                                      else journal)))
    fs = open_fs(bytes(data))
    places = {e["name"]: e["_data_extents"][0][0]
              for e in fs.listdir() if not e["is_dir"] and e["size"]}
    struct.pack_into(">I", data, 1024 + 4, 1 << 8 | 1 << 13)
    struct.pack_into(">I", data, 1024 + 12, places[".journal_info_block"])
    struct.pack_into(">I", data, 1024 + 64, 2000)
    at = places[".journal_info_block"] * BLOCK
    struct.pack_into(">I", data, at, flags)
    struct.pack_into(">QQ", data, at + 36, places[".journal"] * BLOCK,
                     16 * BLOCK)
    return data


class BlocksInUse(unittest.TestCase):
    """How many blocks of a deleted file's have something else in them."""

    def test_counted_by_the_map(self):
        rng = random.Random(3)
        data = bytes(rng.getrandbits(8) for _ in range(140000))

        class Map:
            def allocation(self, first, count):
                return data[first:first + count]

        for _ in range(60):
            start = rng.randrange(len(data) * 8)
            count = rng.randrange(1, rng.choice([9, 600, 600000]))
            used = sum(data[b // 8] >> (7 - b % 8) & 1 for b in range(
                start, min(start + count, len(data) * 8)))
            got = hfsgone.text(Map(), {"_found": "it", "is_dir": False},
                               [(start, count)])
            self.assertIn(hfsgone.REUSED % (used, count) if used
                          else hfsgone.FREE % count, got)

    def test_a_piece_longer_than_any_volume(self):
        # Found by tests/fuzz.py: it was counted block by block.
        class Map:
            def allocation(self, first, count):
                return b"\xff"[first:first + count]

        got = hfsgone.text(Map(), {"_found": "it", "is_dir": False},
                           [(3, 0xFFFFFFFF)] * 8)
        self.assertIn(" 40 of its ", got)


class Gone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = volume()
        cls.fs = open_fs(bytes(cls.data))
        cls.all = {e["path"]: e for e in filesearch.collect(cls.fs, 2)}

    def test_what_is_listed(self):
        gone = sorted(p for p, e in self.all.items() if e["deleted"])
        self.assertEqual(gone, ["/Docs/gone.txt", "/Old", "/Old/Under",
                                "/Old/in it.txt"])
        self.assertNotIn("/" + hfsgone.NAME, self.all)
        self.assertNotIn("/was.txt", self.all)      # it was only renamed
        self.assertEqual(self.fs.damage_texts(), [])

    def free(self):
        """The volume when nothing has taken the deleted file's blocks."""
        data = bytearray(self.data)
        for start, count in self.fs.allocation_fork.extents:
            data[start * BLOCK:(start + count) * BLOCK] = bytes(count * BLOCK)
        return open_fs(bytes(data))

    def test_content_and_what_is_said_of_it(self):
        e, free = self.all["/Docs/gone.txt"], self.free()
        self.assertEqual(e["size"], len(TEXT))
        self.assertTrue(e["modified"])
        self.assertEqual(free.read_file(e), TEXT)
        self.assertEqual(free.read_range(e, 4, 5), TEXT[4:9])
        # An existing file has all of it now.
        for read in (lambda: self.fs.read_file(e),
                     lambda: self.fs.read_range(e, 4, 5)):
            self.assertRaisesRegex(ValueError, "belongs to other files", read)
        text = self.fs.stat(e)["recovery"]
        self.assertIn("in the volume's journal", text)
        self.assertIn("2 of its 2 blocks have been given", text)
        self.assertIn("content of this deleted file is not shown", text)
        self.assertIn("None of its 2 blocks", free.stat(e)["recovery"])

    def test_by_its_number(self):
        e = open_fs(bytes(self.data)).entry_by_node(903)
        self.assertEqual((e["path"], e["deleted"]), ("/Old/in it.txt", True))

    def test_the_space_of_deleted_files_is_not_in_use(self):
        fs = open_fs(hb.build(entries(False)))
        self.assertEqual(len(fs.allocated_extents()),
                         len(self.fs.allocated_extents()))

    def test_a_file_whose_folder_is_not_known(self):
        old = bytes(self.data)
        key = struct.pack(">HI", 6 + 2 * len("in it.txt"), 902)
        self.assertEqual(old.count(key), 1)
        fs = open_fs(old.replace(key, key[:2] + struct.pack(">I", 1999)))
        paths = {e["path"] for e in filesearch.collect(fs, 2)}
        self.assertIn("/$OrphanFiles/in it.txt", paths)
        self.assertEqual(fs.entry_by_node(903)["path"],
                         "/$OrphanFiles/in it.txt")
        top = fs.entry_by_node(hfsgone.NODE)
        self.assertIn("not on the volume", fs.stat(top)["note"])

    def test_a_file_in_more_pieces_than_its_record_has(self):
        e, free = dict(self.all["/Docs/gone.txt"], size=9000), self.free()
        with self.assertRaisesRegex(ValueError, "first 8192 of"):
            free.read_file(e)
        self.assertEqual(len(free.read_range(e, 0, 8192)), 8192)
        self.assertEqual(free.damage_texts(), [])

    def test_content_that_is_nowhere_is_refused(self):
        for more, why in (({"_no_content": hfsgone.LINK}, "several names"),
                          ({"_no_content": hfsgone.PACKED}, "compressed")):
            e = dict(self.all["/Docs/gone.txt"], size=0, **more)
            with self.assertRaisesRegex(ValueError, why):
                self.fs.read_file(e)
            self.assertIn(why, self.fs.stat(e)["recovery"])

    def test_the_catalogs_own_unused_parts(self):
        """A record behind the last one of a node, as an older system
        leaves it."""
        first = hb.build(entries(True))
        at = first.index(struct.pack(">HI", 6 + 2 * len("gone.txt"), 20))
        record = first[at:at + 8 + 16 + 248]
        data = volume(journal=b"\0")
        fs = open_fs(bytes(data))
        fs._index()
        leaf = min(fs.leaves)
        node = fs.catalog.node(leaf)
        end = max(fs.catalog.records(node))
        num, = struct.unpack_from(">H", node, 10)
        free, = struct.unpack_from(">H", node, len(node) - 2 * num - 2)
        self.assertGreaterEqual(free, end)
        place = fs.catalog_fork.extents[0][0] * BLOCK \
            + leaf * fs.catalog.node_size + free + 20
        data[place:place + len(record)] = record
        fs = open_fs(bytes(data))
        e = {e["path"]: e for e in filesearch.collect(fs, 2)}[
            "/Docs/gone.txt"]
        self.assertIn("catalog that is not in use", fs.stat(e)["recovery"])

    def test_a_journal_that_is_elsewhere_or_makes_no_sense(self):
        for data in (volume(flags=2), volume(journal=bytes(
                random.Random(4).choices(range(256), k=16 * BLOCK)))):
            fs = open_fs(bytes(data))
            self.assertFalse([e for e in filesearch.collect(fs, 2)
                              if e["deleted"]])

    def test_folders_that_are_in_each_other(self):
        data = bytes(self.data)
        for name, folder, to in (("Old", 2, 904), ):
            key = struct.pack(">HIH", 6 + 2 * len(name), folder, len(name)) \
                + name.encode("utf-16-be")
            self.assertEqual(data.count(key), 1)
            data = data.replace(key, key[:2] + struct.pack(">I", to)
                                + key[6:])
        fs = open_fs(data)
        paths = {e["path"] for e in filesearch.collect(fs, 2)}
        self.assertTrue(any(p.endswith("in it.txt") for p in paths), paths)


if __name__ == "__main__":
    unittest.main()
