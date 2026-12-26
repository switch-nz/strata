"""BitLocker volumes whose first sector or first copy of the metadata is
damaged (engine/bitlocker.py find_metadata, _read_copies)."""

import os
import struct
import sys
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_bitlocker as build                      # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import bitlocker, headers, volume             # noqa: E402

PLACES = (0x20000, 0x30000, 0x40000)
MAPS = (0x50000, 0x51000)


def three_copies(changes=(), kind=0):
    """The volume of imagebuild_bitlocker with its metadata as Windows 7 and
    later write it: three times, each with a checksum. `changes` are bytes
    changed in copies: (copy, offset in it)."""
    image, _bek = build.build_bitlocker_volume(include_clear=False)
    old = image[build.META_OFF:build.META_OFF + 4096]
    count, = struct.unpack_from("<I", old, 64)
    size = (64 + count + 15) // 16 * 16
    block = bytearray(old[:size])
    struct.pack_into("<HHHH", block, 8, size // 16, 2, 4, 4)
    struct.pack_into("<3Q", block, 32, *PLACES)
    struct.pack_into("<Q", block, 56, build.VH_OFF)
    total = zlib.crc32(bytes(block[:count] if kind else block))
    block += struct.pack("<HHI", 80, 2, total) + bytes(72)
    data = bytearray(image) + bytes(0x60000 - len(image))
    data[build.META_OFF:build.META_OFF + 4096] = bytes(4096)
    struct.pack_into("<3Q", data, 0xB0, *PLACES)
    for at in PLACES:
        data[at:at + len(block)] = block
    for copy, at in changes:
        data[PLACES[copy] + at] ^= 1
    return data


def with_maps(data, bits):
    """`data` with the two descriptors and one map of what is encrypted."""
    head = b"FVE-EOW\0" + struct.pack(
        "<HHIIIIIII", 56, 0, 512, 512, 0x10000, 512, 0, 1, 0) \
        + struct.pack("<3Q", MAPS[0], MAPS[1], 0x52000)
    record = (b"FVE-EOWBR\0".ljust(16, b"\0") + struct.pack("<IQ", 6, 1)
              ).ljust(36, b"\0") + bytes([bits])
    page = b"FVE-EOWBM\0\0\0" + struct.pack(
        "<IIQQQIII", 1024, 0, 0, len(data), 0, 512, 0, 64)
    for at in MAPS:
        data[at:at + len(head)] = head
    data[0x52000:0x52000 + len(page)] = page
    data[0x52200:0x52200 + len(record)] = record
    return data


def opened(data):
    v = bitlocker.BitLocker(BytesImage(bytes(data)))
    return v, v.valid and v.unlock(build.PASSWORD)["unlocked"]


class Copies(unittest.TestCase):

    def check(self, data, says):
        v, ok = opened(data)
        self.assertTrue(ok, v.findings)
        self.assertEqual(v.read(0, 512)[3:11], b"NTFS    ")
        if says:
            self.assertTrue(any(says in f for f in v.findings), v.findings)
        else:
            self.assertEqual(v.findings, [])
        return v

    def test_sound(self):
        self.check(three_copies(), None)

    def test_the_checksum_of_some_windows_7_volumes(self):
        self.check(three_copies(kind=1), None)

    def test_a_damaged_first_copy_is_passed_over(self):
        # The byte is in the password's own entry: that copy still parses,
        # and the right password would have been called wrong.
        for at in range(200, 500, 60):
            with self.subTest(at=at):
                v = self.check(three_copies([(0, at)]), "copy 2 was used")
                self.assertEqual(len(v.protectors), 3)

    def test_no_sound_copy_is_said(self):
        data = three_copies([(0, 30), (1, 30), (2, 30)])
        v, _ok = opened(data)
        self.assertTrue(v.valid)
        self.assertTrue(any("right checksum" in f for f in v.findings))

    def test_a_first_sector_that_points_elsewhere(self):
        data = three_copies()
        struct.pack_into("<3Q", data, 0xB0, 0x1000, 0x2000, 0x3000)
        self.check(data, "found by its signature")
        struct.pack_into("<3Q", data, 0xB0, 0, 0, 0)
        self.check(data, "found by its signature")


class NoFirstSector(unittest.TestCase):

    def test_opened(self):
        data = three_copies()
        data[:512] = bytes(512)
        source = BytesImage(bytes(data))
        layout = volume.scan(source)
        part = layout["partitions"][0]
        self.assertEqual(part["detected"], "BitLocker")
        self.assertIn("first sector of this BitLocker volume is lost",
                      part["note"])
        v = bitlocker.BitLocker(volume.region(source, layout, part))
        self.assertEqual(v.metadata_offsets, list(PLACES))
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])
        self.assertEqual(v.read(0, 512)[3:11], b"NTFS    ")

    def test_the_first_copy_is_gone_too(self):
        data = three_copies([(0, 100)])
        data[:512] = bytes(512)
        v = bitlocker.BitLocker(headers.restore(BytesImage(bytes(data))))
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])

    def test_maps_of_an_unfinished_encryption_count(self):
        for bits, count in ((0x0F, True), (0x3F, False)):
            with self.subTest(bits=bits):
                data = with_maps(three_copies(), bits)
                data[:512] = bytes(512)
                v = bitlocker.BitLocker(headers.restore(
                    BytesImage(bytes(data))))
                self.assertEqual(v.guid == bitlocker.GUID_EOW, count)
                self.assertEqual(bool(getattr(v, "eow", None)), count)

    def test_metadata_of_another_place_is_not_taken(self):
        # A copy of a volume inside another: its offsets are not this one's.
        data = bytes(0x3000) + bytes(three_copies())[512:]
        self.assertIsNone(headers.restore(BytesImage(data)))


if __name__ == "__main__":
    unittest.main()
