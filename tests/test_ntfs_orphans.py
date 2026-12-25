"""Files on NTFS whose folder is gone: its record used again for something
else, damaged, or in a loop. They are listed in a folder of their own."""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ntfs as build                           # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import filesearch, native, treecache          # noqa: E402
from engine.fs import ntfs                                # noqa: E402


def item(n, name, parent, seq, wants, in_use=False, is_dir=False, more=()):
    """Record n, with sequence number seq, in folder `parent` when that
    had the sequence number `wants`."""
    names = [(name, parent, wants)] + list(more)
    return build.mft_record(n, [
        build.resident_attr(0x10, build.std_info())] + [
        build.resident_attr(0x30, build.file_name_body(
            a, p, parent_seq=w, is_dir=is_dir), indexed=True)
        for a, p, w in names] + ([] if is_dir else [
            build.resident_attr(0x80, name.encode())]),
        in_use=in_use, is_dir=is_dir, seq=seq)


FIRST = 40


def volume(*records):
    """The built volume with a file table that also has `records`, from
    record FIRST on."""
    img = bytearray(build.build_ntfs())
    at = len(img)
    table = img[build.MFT_LCN * build.CLUSTER:][
        :build.MFT_RECORDS * build.RECORD]
    table += bytes((FIRST - build.MFT_RECORDS) * build.RECORD)
    img += table + b"".join(records)
    fs = ntfs.NtfsFS(BytesImage(bytes(img)))
    fs._mft_runs = [(at // build.CLUSTER,
                     len(table + b"".join(records)) // build.CLUSTER)]
    fs.record_count = FIRST + len(records)
    fs._cache.clear()
    return fs


def paths(fs):
    return {e["mft"]: e["path"] for e in filesearch.collect(fs, 5)
            if e["mft"] >= FIRST}


class Orphans(unittest.TestCase):
    way = "_tree_py"

    def listed(self, *records):
        fs = volume(*records)
        fs._tree = getattr(fs, self.way)(fs.record_count)
        self.fs = fs
        got = paths(fs)
        top = got.pop(ntfs.ORPHANS, None)
        self.assertEqual(set(fs.build_tree()[0]) - {ntfs.ORPHANS} - set(got),
                         {n for n in fs.build_tree()[0] if n < FIRST})
        self.assertEqual(top, "/$OrphanFiles" if fs.listdir(ntfs.ORPHANS)
                         else None)
        return got

    def test_a_deleted_folder_still_has_its_files(self):
        self.assertEqual(self.listed(
            item(40, "Old", 5, 4, 5, is_dir=True),
            item(41, "a.txt", 40, 9, 3)), {
                40: "/Old", 41: "/Old/a.txt"})

    def test_a_folder_that_is_there_still_has_its_deleted_files(self):
        self.assertEqual(self.listed(
            item(40, "Here", 5, 3, 5, in_use=True, is_dir=True),
            item(41, "a.txt", 40, 9, 3)), {
                40: "/Here", 41: "/Here/a.txt"})

    def test_the_record_is_another_folder_now(self):
        self.assertEqual(self.listed(
            item(40, "New", 5, 4, 5, in_use=True, is_dir=True),
            item(41, "old.txt", 40, 9, 3),
            item(42, "new.txt", 40, 9, 4)), {
                40: "/New", 41: "/$OrphanFiles/old.txt",
                42: "/New/new.txt"})

    def test_used_again_and_deleted_again(self):
        self.assertEqual(self.listed(
            item(40, "New", 5, 5, 5, is_dir=True),
            item(41, "old.txt", 40, 9, 3))[41], "/$OrphanFiles/old.txt")

    def test_the_record_is_a_file_now(self):
        self.assertEqual(self.listed(
            item(40, "New.txt", 5, 4, 5, in_use=True),
            item(41, "Sub", 40, 9, 3, is_dir=True),
            item(42, "a.txt", 41, 9, 8)), {
                40: "/New.txt", 41: "/$OrphanFiles/Sub",
                42: "/$OrphanFiles/Sub/a.txt"})

    def test_the_record_is_damaged(self):
        got = self.listed(bytes(build.RECORD),
                          item(41, "live.txt", 40, 9, 3, in_use=True))
        self.assertEqual(got, {41: "/$OrphanFiles/live.txt"})

    def test_the_record_is_past_the_end_of_the_table(self):
        self.assertEqual(self.listed(item(40, "a.txt", 7777, 9, 3)),
                         {40: "/$OrphanFiles/a.txt"})

    def test_a_live_file_stays_where_it_is(self):
        # What Windows shows goes by the folder, whatever the number says.
        self.assertEqual(self.listed(
            item(40, "Here", 5, 8, 5, in_use=True, is_dir=True),
            item(41, "a.txt", 40, 9, 3, in_use=True))[41], "/Here/a.txt")

    def test_no_number_to_compare(self):
        self.assertEqual(self.listed(
            item(40, "Here", 5, 8, 5, in_use=True, is_dir=True),
            item(41, "a.txt", 40, 9, 0))[41], "/Here/a.txt")

    def test_the_number_starts_again_at_one(self):
        self.assertEqual(self.listed(
            item(40, "Old", 5, 1, 5, is_dir=True),
            item(41, "a.txt", 40, 9, 0xFFFF))[41], "/Old/a.txt")

    def test_folders_inside_each_other(self):
        got = self.listed(
            item(40, "A", 41, 3, 3, in_use=True, is_dir=True),
            item(41, "B", 40, 3, 3, in_use=True, is_dir=True),
            item(42, "a.txt", 41, 9, 3),
            item(43, "Self", 43, 3, 3, in_use=True, is_dir=True))
        self.assertEqual(got, {
            40: "/$OrphanFiles/A", 41: "/$OrphanFiles/A/B",
            42: "/$OrphanFiles/A/B/a.txt", 43: "/$OrphanFiles/Self"})

    def test_one_of_two_names_is_in_a_folder_that_is_gone(self):
        got = self.listed(
            item(40, "New", 5, 4, 5, in_use=True, is_dir=True),
            item(41, "gone.txt", 40, 9, 3, more=[("here.txt", 5, 5)]))
        self.assertIn(41, got)
        self.assertEqual([e["path"] for e in self.fs.listdir(ntfs.ORPHANS)],
                         ["/gone.txt"])
        self.assertIn("here.txt", [e["name"] for e in self.fs.listdir()])

    def test_the_folder_says_what_it_is(self):
        self.listed(item(40, "a.txt", 7777, 9, 3))
        entry = next(e for e in self.fs.listdir()
                     if e["name"] == "$OrphanFiles")
        self.assertTrue(entry["is_dir"])
        self.assertIn("not on the volume", self.fs.stat(entry)["note"])
        self.assertIsNone(self.fs.record(entry["mft"]))
        self.assertEqual(self.fs.streams(entry), [])
        self.assertEqual(self.fs.read_file(entry), b"")

    def test_a_cached_listing_is_the_same(self):
        self.listed(
            item(40, "New", 5, 4, 5, in_use=True, is_dir=True),
            item(41, "old.txt", 40, 9, 3),
            item(42, "gone.txt", 40, 9, 3, more=[("here.txt", 5, 5)]))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "tree")
            self.assertTrue(treecache.save(path, self.fs._tree, "x"))
            nodes, children = treecache.load(path, "x")
        self.assertEqual({k: sorted(v) for k, v in children.items()},
                         {k: sorted(v) for k, v
                          in self.fs._tree[1].items()})
        self.assertEqual(nodes[41]["parent"], ntfs.ORPHANS)


@unittest.skipUnless(native.available(), "native sidecar not available")
class OrphansNative(Orphans):
    way = "_tree_native"


if __name__ == "__main__":
    unittest.main()
