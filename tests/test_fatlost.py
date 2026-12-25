"""Folders on FAT and exFAT that nothing names (engine/fs/fatlost.py)."""

import os
import random
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_fat as build                            # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import filesearch, timeline, treecache        # noqa: E402
from engine.fs import exfat, fat, fatlost                 # noqa: E402

TOP = "/" + fatlost.NAME


def free_fat(data, fs, clusters):
    """Clear the clusters' entries in both tables."""
    size = fs.fat_size * fs.bytes_per_sector
    for n in range(fs.num_fats):
        at = fs.reserved_sectors * fs.bytes_per_sector + n * size
        for c in clusters:
            if fs.bits == 12:
                i = at + c + c // 2
                if c & 1:
                    data[i] &= 0x0F
                    data[i + 1] = 0
                else:
                    data[i] = 0
                    data[i + 1] &= 0xF0
            else:
                width = fs.bits // 8
                data[at + c * width:at + (c + 1) * width] = bytes(width)


def fat_without_folder(bits):
    """(the volume, what its SUBDIR lists) with the entry of SUBDIR written
    over and its clusters, which follow each other here, freed."""
    data = bytearray(build.build_fat(bits))
    fs = fat.FatFS(BytesImage(bytes(data)))
    sub = next(e for e in fs.listdir(0) if e["name"] == "SUBDIR")
    first, second = build.FAT_LAYOUT["subdir"]["clusters"]
    want = sorted(e["name"] for e in fs.listdir(sub["start_cluster"]))
    # The second cluster of the folder, moved to follow the first.
    a, b = (fs.cluster_offset(c) for c in (first + 1, second))
    data[a:a + 512], data[b:b + 512] = data[b:b + 512], bytes(512)
    data[sub["entry_offset"]:sub["entry_offset"] + 32] = build.short_entry(
        b"OTHER   TXT", 0x20, 0, 0)
    free_fat(data, fs, (first, first + 1, second))
    return bytes(data), first, want


def exfat_without_folder():
    data = bytearray(build.build_exfat())
    fs = exfat.ExfatFS(BytesImage(bytes(data)))
    sub = next(e for e in fs.listdir(0) if e["name"] == "Subdir")
    want = sorted(e["name"] for e in fs.listdir(sub["start_cluster"]))
    # An unused entry of another kind in place of each of its set.
    at = sub["entry_offset"]
    del at
    raw = "Subdir".encode("utf-16-le")
    k = data.index(raw) - 2 - 64
    for n in range(3):
        data[k + 32 * n:k + 32 * (n + 1)] = b"\x20" + bytes(31)
    first, count = (build.EXFAT_LAYOUT["subdir"][x]
                    for x in ("cluster", "count"))
    at = fs.cluster_offset(fs._bitmap_start)
    for c in range(first, first + count):
        data[at + (c - 2) // 8] &= ~(1 << (c - 2) % 8)
    return bytes(data), first, want


def under(fs, path):
    return {e["path"][len(path) + 1:]: e
            for e in filesearch.collect(fs, fs.root_node)
            if e["path"].startswith(path + "/")}


class Found(unittest.TestCase):

    def check(self, make, data, first, want):
        fs = make(BytesImage(data))
        # Opening and listing does not go through the volume.
        self.assertNotIn(fatlost.NAME, [e["name"] for e in fs.listdir(0)])
        folder = "Folder at cluster %d" % first
        got = under(fs, TOP)
        self.assertEqual(sorted(got), sorted(
            [folder] + [folder + "/" + n for n in want]))
        self.assertTrue(all(e["deleted"] for e in got.values()))
        self.assertEqual(len({e["id"] for e in got.values()}), len(got))
        top = next(e for e in fs.listdir(0) if e["name"] == fatlost.NAME)
        self.assertFalse(top["deleted"])
        self.assertIn("not on the volume", fs.stat(top)["note"])
        self.assertIn("free clusters", fs.stat(got[folder])["note"])
        for e in got.values():
            fs.read_range(e, 0, 10)
            fs.read_file(e)
        # Nothing of it counts as in use.
        for a, b in fs.allocated_extents():
            self.assertFalse(a <= fs.cluster_offset(first) < b)
        return fs, got

    def test_fat(self):
        for bits in (12, 16, 32):
            with self.subTest(bits=bits):
                self.check(fat.FatFS, *fat_without_folder(bits))

    def test_exfat(self):
        data, first, want = exfat_without_folder()
        fs, got = self.check(exfat.ExfatFS, data, first, want)
        name = "Folder at cluster %d/Inner.txt" % first
        self.assertEqual(fs.read_file(got[name]), b"inner\n")

    def test_the_timeline_goes_there_too(self):
        data, first, _want = fat_without_folder(16)
        fs = fat.FatFS(BytesImage(data))
        paths = [row[0]["path"] if isinstance(row, tuple) else row["path"]
                 for row in timeline.walk(fs)]
        self.assertTrue(any(p.startswith(TOP + "/") for p in paths))
        fs = fat.FatFS(BytesImage(data))
        entry, _why = timeline.resolve(
            fs, TOP + "/Folder at cluster %d" % first)
        self.assertEqual(entry["start_cluster"], first)

    def test_sound_volumes_have_none(self):
        for make, data in ((fat.FatFS, build.build_fat(12)),
                           (fat.FatFS, build.build_fat(16)),
                           (fat.FatFS, build.build_fat(32)),
                           (exfat.ExfatFS, build.build_exfat())):
            fs = make(BytesImage(bytes(data)))
            self.assertEqual(under(fs, TOP), {})
            self.assertEqual(fs._lost, [])


class Kinds(unittest.TestCase):

    def test_a_folder_that_names_another_cluster_is_not_one(self):
        """As inside the image of another volume."""
        data, first, _want = fat_without_folder(16)
        fs = fat.FatFS(BytesImage(data))
        data = bytearray(data)
        struct.pack_into("<H", data, fs.cluster_offset(first) + 26, 40)
        fs = fat.FatFS(BytesImage(bytes(data)))
        self.assertNotIn(first, fs.find_lost())

    def test_noise_and_text(self):
        rng = random.Random(5)
        fs = fat.FatFS(BytesImage(bytes(build.build_fat(16))))
        ex = exfat.ExfatFS(BytesImage(bytes(build.build_exfat())))
        for n in range(3000):
            head = bytes(rng.getrandbits(8) for _ in range(512))
            if n % 3 == 0:
                head = bytes(32 + b % 90 for b in head)
            elif n % 3 == 1:
                head = head[:32] + bytes(480)
            self.assertIsNone(fatlost.fat_kind(fs, 30, head))
            self.assertIsNone(fatlost.exfat_kind(ex, 30, head))

    def test_nested_and_looping_folders(self):
        class Fs(object):
            pass
        kids = {1: [2], 2: [3], 3: [], 4: [5], 5: [4], 6: [6]}
        self.assertEqual(sorted(fatlost.tops(
            Fs(), {c: [c] for c in kids}, kids.get)), [1, 4, 6])


class Kept(unittest.TestCase):

    def test_what_was_found_is_kept(self):
        data, first, _want = fat_without_folder(16)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x-lost.json")

            def store(stamp):
                return (lambda: treecache.load_lost(path, stamp),
                        lambda found: treecache.save_lost(path, found, stamp))
            fs = fat.FatFS(BytesImage(data))
            fs.lost_store = store("a")
            self.assertEqual(fs.find_lost(), [first])
            again = fat.FatFS(BytesImage(data))
            again.lost_store = store("a")
            again._free_clusters = None         # not gone through again
            self.assertEqual(again.find_lost(), [first])
            self.assertEqual(sorted(under(fs, TOP)), sorted(under(again, TOP)))
            other = fat.FatFS(BytesImage(data))
            other.lost_store = store("b")       # the image has changed
            with self.assertRaises(TypeError):
                other._free_clusters = None
                other.find_lost()


if __name__ == "__main__":
    unittest.main()
