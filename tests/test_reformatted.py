"""A volume that was formatted again over another file system, whose marks are
still there: the listing and what opens must be the same, and the newer one."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_btrfs                                           # noqa: E402
import imagebuild_ext4                                            # noqa: E402
import imagebuild_fat                                             # noqa: E402
import imagebuild_ntfs                                            # noqa: E402
import imagebuild_xfs                                             # noqa: E402
import imagebuild_zfs                                             # noqa: E402
from engine import volume                                         # noqa: E402
from engine.fs import ntfs, zpool                                 # noqa: E402


class MemSource(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, offset, length):
        return self.data[offset:offset + length]


FRONT = 8192            # ZFS leaves this much of what was there


def over(old, new, keep=0):
    """What is left when `new` is written over `old`, all but the first
    `keep` bytes of it and the parts with nothing in them."""
    out = bytearray(old.ljust(len(new), b"\0"))
    for at in range(keep, len(new), 512):
        part = new[at:at + 512]
        if any(part):
            out[at:at + len(part)] = part
    return bytes(out)


class Reformatted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zfs = imagebuild_zfs.build()
        cls.btrfs = imagebuild_btrfs.build()

    def both(self, data):
        source = MemSource(data)
        return volume.probe_vbr(source, 0), ntfs.open_fs(source).name

    def test_a_pool_over_others(self):
        for name, old in (("FAT12", imagebuild_fat.build_fat(12)),
                          ("FAT16", imagebuild_fat.build_fat(16)),
                          ("ext4", imagebuild_ext4.build_ext4()),
                          ("XFS", imagebuild_xfs.build())):
            data = over(old, self.zfs, FRONT)
            self.assertEqual(data[:FRONT], old[:FRONT], name)
            self.assertEqual(self.both(data), ("ZFS", "ZFS"), name)

    def test_fat_over_a_pool(self):
        for bits in (12, 16):
            data = bytearray(over(self.zfs, imagebuild_fat.build_fat(bits)))
            data[16 << 10:17 << 10] = bytes(1024)       # its tables
            self.assertTrue(zpool.detect(MemSource(bytes(data))))
            listed, opened = self.both(bytes(data))
            self.assertEqual(listed, "FAT%d" % bits)
            self.assertTrue(opened.startswith("FAT"), opened)

    def test_fat_over_btrfs(self):
        fat = imagebuild_fat.build_fat(12)
        data = fat[:0x10000] + self.btrfs[0x10000:]
        listed, opened = self.both(data)
        self.assertEqual(listed, "FAT12")
        self.assertTrue(opened.startswith("FAT"), opened)
        self.assertEqual(self.both(self.btrfs), ("Btrfs", "Btrfs"))

    def test_ntfs_says_when_it_was_made(self):
        old = imagebuild_ntfs.build_ntfs()
        size = max(len(old), len(self.zfs))
        # The labels, on an NTFS volume that has nothing in those places.
        data = bytearray(old.ljust(size, b"\0"))
        for at, n in ((16 << 10, 240 << 10),):
            data[at:at + n] = self.zfs[at:at + n]
        source = MemSource(bytes(data))
        for made, want in ((imagebuild_zfs.WHEN - 1, True),
                           (imagebuild_zfs.WHEN + 1, False), (None, True)):
            with mock.patch.object(zpool, "_ntfs_made", return_value=made):
                self.assertEqual(zpool.on_top(source), want)
        made = zpool._ntfs_made(MemSource(old), 0, old[:512])
        self.assertTrue(1 << 30 < made < 1 << 31, made)


if __name__ == "__main__":
    unittest.main()
