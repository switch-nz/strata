"""Names left in a folder's index on NTFS, in the parts not in use."""

import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ntfs as build                           # noqa: E402
from test_ntfs_orphans import item, volume                # noqa: E402
from engine import filesearch, hashing, timeline          # noqa: E402

SIZE = 4096
LCN = 104               # where the folder's two index blocks go
FOLDER, SEQ = 40, 7


def entry(name, number, seq, size=5, namespace=3, folder=FOLDER, fseq=SEQ,
          times=None, is_dir=False):
    fn = build.file_name_body(name, folder, size=size, namespace=namespace,
                              parent_seq=fseq, times=times, is_dir=is_dir)
    length = 16 + len(fn) + 7 & ~7
    return (struct.pack("<QHHI", number | seq << 48, length, len(fn), 0)
            + fn).ljust(length, b"\0")


def block(live, left, vcn=0, cover=0):
    """An index block: `live` entries in use and `left` behind them, of which
    the end of what is in use covers the first `cover` bytes."""
    body = bytearray(SIZE)
    body[:4] = b"INDX"
    struct.pack_into("<HHQQ", body, 4, 0x28, SIZE // 512 + 1, 0, vcn)
    used = b"".join(live) + struct.pack("<QHHI", 0, 16, 0, 2)
    struct.pack_into("<IIIB", body, 24, 0x28, 0x28 + len(used), SIZE - 24, 0)
    old = b"".join(left)[cover:]
    body[64:64 + len(used) + len(old)] = used + old
    build._apply_usa(body, 0x28)
    return bytes(body)


def folder(blocks=2, used=1, in_use=True, seq=SEQ):
    return build.mft_record(FOLDER, [
        build.resident_attr(0x30, build.file_name_body(
            "Here", 5, parent_seq=5, is_dir=True), indexed=True),
        build.resident_attr(0x90, struct.pack(
            "<IIIB3xIIIB3xQHHIQ", 0x30, 1, SIZE, 4, 16, 40, 40, 1,
            0, 24, 0, 3, 0), name="$I30"),
        build.nonresident_attr(0xA0, [(LCN, blocks * 4)], blocks * SIZE,
                               name="$I30"),
        build.resident_attr(0xB0, struct.pack("<Q", used), name="$I30")],
        is_dir=True, in_use=in_use, seq=seq)


class Names(unittest.TestCase):

    def fs(self, blocks, *records, **more):
        return self.fs_of(folder(**more), blocks, *records)

    def fs_of(self, record, blocks, *records):
        fs = volume(record, *records)
        img = bytearray(fs.source.data)
        at = LCN * build.CLUSTER
        self.assertFalse(any(img[at:at + 2 * SIZE]))
        for k, raw in enumerate(blocks):
            img[at + k * SIZE:at + (k + 1) * SIZE] = raw
        fs.source.data = bytes(img)
        return fs

    def left(self, fs):
        return {e["name"]: e for e in fs.listdir(FOLDER, "/Here")
                if e.get("name_only")}

    def test_a_name_whose_record_is_another_file_now(self):
        fs = self.fs([block([entry("a.txt", 41, 3)],
                            [entry("old.txt", 42, 8, size=1234)])],
                     item(41, "a.txt", FOLDER, 3, SEQ, in_use=True),
                     item(42, "new.txt", 5, 9, 5, in_use=True))
        got = self.left(fs)
        self.assertEqual(list(got), ["old.txt"])
        e = got["old.txt"]
        self.assertTrue(e["deleted"])
        self.assertEqual((e["path"], e["size"], e["size_was"], e["number"]),
                         ("/Here/old.txt", 0, 1234, 42))
        self.assertEqual(e["modified"],
                         build.iso(build.FN_TIMES["modified"]))
        text = fs.stat(e)["recovery"]
        self.assertIn("Only a name is left", text)
        self.assertIn('is now or was last "new.txt"', text)
        with self.assertRaises(ValueError):
            fs.read_file(e)
        with self.assertRaises(ValueError):
            fs.read_range(e, 0, 10)
        self.assertEqual(fs.streams(e), [])

    def test_a_file_that_is_still_listed_is_not_listed_twice(self):
        fs = self.fs([block([entry("a.txt", 41, 3)],
                            [entry("a.txt", 41, 3), entry("b.txt", 42, 4)])],
                     item(41, "a.txt", FOLDER, 3, SEQ, in_use=True),
                     item(42, "b.txt", FOLDER, 5, SEQ))
        self.assertEqual(self.left(fs), {})

    def test_an_earlier_file_of_the_same_name(self):
        fs = self.fs([block([entry("a.txt", 41, 3)],
                            [entry("a.txt", 41, 1), entry("a.txt", 42, 4)])],
                     item(41, "a.txt", FOLDER, 3, SEQ, in_use=True),
                     item(42, "x.txt", 5, 9, 5, in_use=True))
        # What is there comes first.
        self.assertEqual([(e["name"], e.get("number"), e["deleted"])
                          for e in fs.listdir(FOLDER, "/Here")],
                         [("a.txt", None, False), ("a.txt", 41, True),
                          ("a.txt", 42, True)])

    def test_a_file_that_was_renamed(self):
        fs = self.fs([block([entry("new.txt", 41, 3)],
                            [entry("old.txt", 41, 3)])],
                     item(41, "new.txt", FOLDER, 3, SEQ, in_use=True))
        e = self.left(fs)["old.txt"]
        self.assertIn('another folder: "new.txt"', fs.stat(e)["recovery"])

    def test_the_start_of_the_entry_is_written_over(self):
        fs = self.fs([block([], [entry("old.txt", 41, 3)], cover=16)],
                     item(41, "x.txt", 5, 9, 5, in_use=True))
        e = self.left(fs)["old.txt"]
        self.assertIsNone(e["number"])
        self.assertIn("written over", fs.stat(e)["recovery"])

    def test_two_of_the_times_are_written_over(self):
        """By the 16 bytes that end what is in use; the rest is whole."""
        raw = bytearray(entry("old.txt", 42, 8, size=1234))
        end = struct.pack("<QHHI", 0, 16, 0, 2)
        raw[16 + 8:16 + 24] = end
        fs = self.fs([block([entry("a.txt", 41, 3)], [bytes(raw)])],
                     item(41, "a.txt", FOLDER, 3, SEQ, in_use=True),
                     item(42, "new.txt", 5, 9, 5, in_use=True))
        e = self.left(fs)["old.txt"]
        self.assertEqual((e["number"], e["size_was"]), (42, 1234))
        self.assertIsNone(e["modified"])
        self.assertEqual(e["accessed"],
                         build.iso(build.FN_TIMES["accessed"]))

    def test_the_newest_of_several_copies(self):
        times = dict(build.FN_TIMES)
        times["mft_modified"] = build.SI_TIMES["mft_modified"]
        older, newer = sorted((build.FN_TIMES, times),
                              key=lambda t: t["mft_modified"])
        fs = self.fs([block([], [
            entry("old.txt", 41, 3, size=1, times=older),
            entry("old.txt", 41, 3, size=2, times=newer),
            entry("old.txt", 41, 3, size=1, times=older)])])
        self.assertEqual(self.left(fs)["old.txt"]["size_was"], 2)

    def test_short_names(self):
        fs = self.fs([block([entry("A long name.txt", 41, 3, namespace=1),
                             entry("ALONGN~1.TXT", 41, 3, namespace=2)], [
            entry("ALONGN~1.TXT", 41, 3, namespace=2),
            entry("Other name.txt", 42, 3, namespace=1),
            entry("OTHERN~1.TXT", 42, 3, namespace=2),
            entry("THIRDN~1.TXT", 43, 3, namespace=2, size=77)])],
            item(41, "A long name.txt", FOLDER, 3, SEQ, in_use=True))
        self.assertEqual(sorted(self.left(fs)),
                         ["Other name.txt", "THIRDN~1.TXT"])

    def test_a_block_that_was_given_up(self):
        two = [block([entry("a.txt", 41, 3)], []),
               block([entry("old.txt", 42, 8)], [], vcn=4)]
        rec = item(41, "a.txt", FOLDER, 3, SEQ, in_use=True)
        self.assertEqual(list(self.left(self.fs(two, rec))), ["old.txt"])
        # In use, it says that the file is there, and its record is not.
        e = self.left(self.fs(two, rec, used=3))["old.txt"]
        self.assertFalse(e["deleted"])

    def test_a_deleted_folder(self):
        fs = self.fs([block([entry("old.txt", 41, 8)], [])],
                     item(41, "x.txt", 5, 9, 5, in_use=True),
                     in_use=False, seq=SEQ + 1)
        self.assertTrue(self.left(fs)["old.txt"]["deleted"])

    def test_the_end_of_the_folders_own_record(self):
        """Where the index of a small folder was."""
        raw = bytearray(folder())
        used, = struct.unpack_from("<I", raw, 24)
        left = entry("old.txt", 42, 8, size=1234) + \
            entry("of another folder.txt", 43, 8, folder=FOLDER + 1)
        at = (max(used, 512) + 7 & ~7) + 8
        self.assertLess(at + len(left), 1022)   # clear of the sector's end
        raw[at:at + len(left)] = left
        bad = entry("no such record.txt", 1 << 40, 8)
        got = self.left(self.fs_of(bytes(raw), [block([], [bad])]))
        self.assertEqual(sorted(got), ["no such record.txt", "old.txt"])
        self.assertEqual((got["old.txt"]["number"],
                          got["old.txt"]["size_was"]), (42, 1234))
        self.assertIsNone(got["no such record.txt"]["number"])

    def test_the_index_of_another_folder(self):
        fs = self.fs([block([], [entry("x.txt", 41, 3, folder=39),
                                 entry("y.txt", 41, 3, fseq=SEQ - 1)])])
        self.assertEqual(self.left(fs), {})

    def test_a_damaged_record_is_named_by_its_folder(self):
        fs = self.fs([block([entry("a.txt", 41, 3, size=99)], [])],
                     bytes(build.RECORD))
        e = self.left(fs)["a.txt"]
        self.assertFalse(e["deleted"])
        self.assertTrue(e["damaged"])
        self.assertEqual(e["size_was"], 99)
        self.assertIn("file record, 41, cannot be read", fs.stat(e)["note"])

    def test_a_listed_name_whose_record_is_another_files_now(self):
        # Copied while in use: the folder is older than the file table.
        fs = self.fs([block([entry("a.txt", 41, 3, size=99),
                             entry("ATXT~1.TXT", 41, 3, namespace=2),
                             entry("b.txt", 42, 4)], [])],
                     item(41, "new.txt", 5, 5, 5, in_use=True),
                     item(42, "b.txt", FOLDER, 4, SEQ, in_use=True))
        got = self.left(fs)
        self.assertEqual(list(got), ["a.txt"])
        self.assertFalse(got["a.txt"]["deleted"])
        self.assertEqual(got["a.txt"]["size_was"], 99)
        self.assertIn('another file\'s: new.txt', fs.stat(got["a.txt"])["note"])
        # The other way round: a file newer than the table, whose record was
        # still free there.
        fs = self.fs([block([entry("a.txt", 41, 5)], [])],
                     item(41, "older.txt", 5, 5, 5))
        self.assertIn("a.txt", self.left(fs))
        # One that was deleted since the folder was read is not a file here.
        fs = self.fs([block([entry("a.txt", 41, 4)], [])],
                     item(41, "older.txt", 5, 5, 5))
        self.assertNotIn("a.txt", self.left(fs))

    def test_a_walk_and_hashing(self):
        fs = self.fs([block([], [entry("old.txt", 41, 3),
                                 entry("Sub", 42, 3, is_dir=True)])])
        found = [e for e in filesearch.collect(fs, 5) if e.get("name_only")]
        self.assertEqual({e["path"]: e["is_dir"] for e in found},
                         {"/Here/old.txt": False, "/Here/Sub": True})
        self.assertEqual(len({e["mft"] for e in found}), 2)
        failures = []
        self.assertEqual(hashing.hash_many(fs, found, failures=failures), [])
        self.assertEqual(failures, [])
        self.assertIn("/Here/old.txt",
                      [e["path"] for e in timeline.walk(fs)])

    def test_noise(self):
        rng = random.Random(4)
        good = block([entry("a.txt", 41, 3)],
                     [entry("old%d.txt" % n, 50 + n, 8) for n in range(20)])
        for _ in range(300):
            raw = bytearray(good)
            for _ in range(rng.randint(1, 60)):
                raw[rng.randrange(SIZE)] = rng.randrange(256)
            fs = self.fs([bytes(raw)])
            for e in self.left(fs).values():
                fs.stat(e)


class Folders(unittest.TestCase):

    def test_the_timeline_has_what_is_in_a_deleted_folder(self):
        fs = volume(item(40, "Old", 5, 4, 5, is_dir=True),
                    item(41, "a.txt", 40, 9, 3))
        self.assertIn("/Old/a.txt", [e["path"] for e in timeline.walk(fs)])


if __name__ == "__main__":
    unittest.main()
