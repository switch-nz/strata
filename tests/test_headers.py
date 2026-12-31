"""Volumes whose first sectors are lost, opened by the copies they keep
(engine/headers.py)."""

import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_apfs                                    # noqa: E402
import imagebuild_btrfs                                   # noqa: E402
import imagebuild_ext4                                    # noqa: E402
import imagebuild_fat                                     # noqa: E402
import imagebuild_hfsplus                                 # noqa: E402
import imagebuild_luks                                    # noqa: E402
import imagebuild_ntfs                                    # noqa: E402
import imagebuild_xfs                                     # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import filesearch, headers, luks, volume      # noqa: E402
from engine.fs import ntfs                                # noqa: E402
from engine.vhdx import crc32c                            # noqa: E402


def lost(data, length, at=0):
    out = bytearray(data)
    out[at:at + length] = bytes(length)
    return bytes(out)


def content(fs, e):
    try:
        return fs.read_file(e)
    except ValueError as exc:       # a deleted file whose space was reused
        return str(exc)


def opened(data):
    """(paths, the partition's entry, the file system) of a whole image."""
    source = BytesImage(data)
    layout = volume.scan(source)
    part = layout["partitions"][0]
    if not part.get("detected"):
        return None, part, None
    fs = ntfs.open_fs(volume.region(source, layout, part))
    root = getattr(fs, "root_node", None)
    out = {}
    for e in filesearch.collect(fs, root):
        out[e["path"]] = None if e["is_dir"] else content(fs, e)
    return out, part, fs


class Lost(unittest.TestCase):

    def check(self, data, what, where, length=512, at=0, kind=None):
        want, before, _fs = opened(data)
        self.assertTrue(want)
        self.assertNotIn("is lost", before.get("note") or "")
        got, part, fs = opened(lost(data, length, at))
        self.assertEqual(got, want)
        self.assertEqual(part["detected"], before["detected"])
        self.assertIn("The %s of this volume is lost" % what, part["note"])
        self.assertIn("copy of it from " + where, part["note"])
        self.assertTrue(any("is lost" in t for t in fs.damage_texts()))
        return fs

    def test_ntfs(self):
        self.check(imagebuild_ntfs.build_ntfs(), "boot sector",
                   "the last sector")

    def test_exfat(self):
        data = bytearray(imagebuild_fat.build_exfat())
        self.assertEqual(headers._exfat(BytesImage(bytes(data)))[0][0][1][:11],
                         data[:11])
        self.check(bytes(data), "boot sector", "sector 12")

    def test_fat32(self):
        raw = bytearray(512)
        raw[:3], raw[82:90], raw[510:] = b"\xeb\x58\x90", b"FAT32   ", \
            b"\x55\xaa"
        struct.pack_into("<HBHB", raw, 11, 512, 1, 32, 2)
        struct.pack_into("<I", raw, 32, 2000)
        data = bytearray(2000 * 512)
        data[6 * 512:7 * 512] = raw
        self.assertIsNone(headers.restore(BytesImage(bytes(data))))
        data[32 * 512:32 * 512 + 8] = b"\xf8\xff\xff\x0f\xff\xff\xff\x0f"
        got = headers.restore(BytesImage(bytes(data)))
        self.assertEqual(got.read_at(0, 512), bytes(raw))
        self.assertIn("sector 6", got.repaired)

    def test_ext(self):
        # 1 KB blocks: group 1 starts at block 8193 and has a copy of the
        # superblock, and of the group descriptors after it.
        data = bytearray(imagebuild_ext4.build_ext2_legacy())
        self.assertEqual(struct.unpack_from("<I", data, 1024 + 24)[0], 0)
        data = data.ljust(8300 * 1024, b"\0")
        struct.pack_into("<I", data, 1024 + 4, 8300)
        at = 8193 * 1024
        data[at:at + 2048] = data[1024:3072]
        struct.pack_into("<H", data, at + 90, 1)
        # The second group's descriptor points where the first one's does.
        size = 32
        for base in (2048, at + 1024):
            data[base + size:base + 2 * size] = data[base:base + size]
        fs = self.check(bytes(data), "superblock", "block group 1", 1024,
                        1024)
        self.assertEqual(len(fs.damage_texts()), 1)
        fs = self.check(bytes(data), "superblock", "block group 1", 2048,
                        1024)
        self.assertTrue(any("A copy of it from elsewhere" in t
                            for t in fs.damage_texts()))

    def test_ext_group_descriptors_alone(self):
        data = bytearray(imagebuild_ext4.build_ext2_legacy())
        data = data.ljust(8300 * 1024, b"\0")
        struct.pack_into("<I", data, 1024 + 4, 8300)
        data[2080:2112] = data[2048:2080]
        data[8194 * 1024:8195 * 1024] = data[2048:3072]
        want = opened(bytes(data))[0]
        got, _part, fs = opened(lost(data, 1024, 2048))
        self.assertEqual(got, want)
        self.assertTrue(fs.damage_texts())

    def test_xfs(self):
        data = bytearray(imagebuild_xfs.summed(imagebuild_xfs.build()))
        data[102400:102912] = data[:512]
        self.check(bytes(data), "superblock", "allocation group 1")

    def test_hfsplus(self):
        data = imagebuild_hfsplus.build([])
        size = struct.unpack_from(">I", data, 1024 + 40)[0]
        data = bytearray(data)
        end = struct.unpack_from(">I", data, 1024 + 44)[0] * size
        self.assertEqual(len(data), end)
        data[-1024:-512] = data[1024:1536]
        got = headers.restore(BytesImage(lost(data, 2048)))
        self.assertEqual(got.read_at(1024, 512), bytes(data[1024:1536]))

    def test_apfs(self):
        data = imagebuild_apfs.build_two_volumes()
        copy = bytearray(data[:4096])           # a checkpoint's
        struct.pack_into("<QQI", copy, 8, 1, 7, 0x80000001)
        struct.pack_into("<Q", copy, 0, imagebuild_apfs.fletcher64(
            bytes(copy)))
        data += bytes(copy)
        source = BytesImage(lost(data, 4096))
        layout = volume.scan(source)
        self.assertEqual([p["detected"] for p in layout["partitions"]],
                         ["APFS", "APFS"])
        for p, q in zip(layout["partitions"],
                        volume.scan(BytesImage(data))["partitions"]):
            fs = ntfs.open_fs(volume.region(source, layout, p))
            self.assertTrue(fs.listdir(fs.root_node, "/"))
            self.assertEqual(p["label"], q["label"])
        # Behind a wiped partition table the container starts further on:
        # its copy is not that of a volume at the start of the disk.
        self.assertIsNone(headers.restore(BytesImage(
            bytes(65536) + lost(data, 4096))))

    def test_btrfs(self):
        data = bytearray(imagebuild_btrfs.build())
        data = data.ljust((64 << 20) + 4096, b"\0")
        copy = bytearray(data[65536:65536 + 4096])
        struct.pack_into("<Q", copy, 48, 64 << 20)
        struct.pack_into("<I", copy, 0, crc32c(bytes(copy[32:])))
        data[64 << 20:] = copy
        want = opened(bytes(data))[0]
        got, part, _fs = opened(lost(data, 4096, 65536))
        self.assertEqual(got, want)
        self.assertIn("64 MB", part["note"])


    def test_luks2(self):
        data = imagebuild_luks.build_luks2("word", kdf="pbkdf2")[0]
        for length in (512, 4096, imagebuild_luks.HDR_SIZE):
            with self.subTest(length=length):
                source = BytesImage(lost(data, length))
                layout = volume.scan(source)
                part = layout["partitions"][0]
                self.assertEqual(part["detected"], "LUKS")
                self.assertIn("16 KB", part["note"])
                vault = luks.Luks(volume.region(source, layout, part))
                self.assertEqual(vault.uuid, imagebuild_luks.UUID)
                self.assertTrue(vault.unlock("word")["unlocked"])
        copy = bytearray(lost(data, 512))
        copy[imagebuild_luks.HDR_SIZE + 5000] ^= 1
        self.assertIsNone(headers.restore(BytesImage(bytes(copy))))


class NotLost(unittest.TestCase):

    def test_nothing_there(self):
        rng = random.Random(1)
        noise = bytes(rng.getrandbits(8) for _ in range(1 << 18))
        for data in (bytes(1 << 20), noise, b"", bytes(100)):
            self.assertIsNone(headers.restore(BytesImage(data)))

    def test_a_copy_that_points_at_nothing(self):
        data = bytearray(imagebuild_ntfs.build_ntfs())
        copy = bytes(data[-512:])
        self.assertIsNone(headers.restore(BytesImage(
            bytes(len(data) - 512) + copy)))

    def test_what_is_recognised_is_left_alone(self):
        # An old volume's copy at the end of one that was made since.
        data = bytearray(imagebuild_ext4.build_ext2_legacy())
        data += bytes(1 << 20) + imagebuild_ntfs.build_ntfs()
        part = volume.scan(BytesImage(bytes(data)))["partitions"][0]
        self.assertEqual(part["detected"], "ext2")

    def test_reads_across_a_patch(self):
        got = headers.Patched(BytesImage(bytes(range(20))), [(4, b"abcd")],
                              "")
        self.assertEqual(got.read_at(2, 8), b"\2\3abcd\x08\x09")
        self.assertEqual(got.read_at(5, 2), b"bc")
        self.assertEqual(got.read_at(18, 9), b"\x12\x13")


if __name__ == "__main__":
    unittest.main()
